package com.inventage.keycloak.timeout.grants;

import com.inventage.keycloak.timeout.authentication.RoleBasedTimeoutAuthenticator;
import com.inventage.keycloak.timeout.authentication.RoleBasedTimeoutAuthenticatorFactory;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.OAuthErrorException;
import org.keycloak.events.Details;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.grants.RefreshTokenGrantType;
import org.keycloak.representations.RefreshToken;
import org.keycloak.representations.idm.OAuth2ErrorRepresentation;

import java.util.Map;
import java.util.stream.Stream;

import static com.inventage.keycloak.timeout.authentication.RoleBasedTimeoutAuthenticatorFactory.ROLE_IDLE_TIMEOUTS;
import static com.inventage.keycloak.timeout.authentication.RoleBasedTimeoutAuthenticatorFactory.ROLE_MAX_TIMEOUTS;
import static com.inventage.keycloak.timeout.util.TimeoutValidator.isTimeoutReached;
import static com.inventage.keycloak.timeout.util.TimeoutValidator.parseConfig;
import static org.jboss.logging.Logger.getLogger;
import static org.keycloak.common.util.Time.currentTime;
import static org.keycloak.events.Errors.SESSION_EXPIRED;
import static org.keycloak.models.AuthenticationExecutionModel.Requirement.DISABLED;
import static org.keycloak.util.TokenUtil.TOKEN_TYPE_OFFLINE;
import static org.keycloak.util.TokenUtil.TOKEN_TYPE_REFRESH;

/**
 * Precedes the token refresh {@link RefreshTokenGrantType#process(Context)} to enforce role-based timeouts on the
 * back-channel.
 * This complements the {@link RoleBasedTimeoutAuthenticator} by catching activity from mobile apps,
 * SPAs, or other clients performing background refreshes.
 * <p>
 * When a timeout is reached, the user session is removed and an {@code invalid_grant} error response is
 * <em>returned</em>. It must not be thrown as {@code CorsErrorResponseException}: since Keycloak 26.8 such exceptions
 * roll back the transaction, which would also roll back the removal of the user session.
 * </p>
 */
public class TimeoutAwareRefreshTokenGrantType extends RefreshTokenGrantType {

    private static final Logger logger = getLogger(TimeoutAwareRefreshTokenGrantType.class);

    @Override
    public Response process(Context context) {
        final Response timeoutResponse = checkForRoleBasedTimeout(context);
        if (timeoutResponse != null) {
            return timeoutResponse;
        }
        return super.process(context);
    }

    /**
     * @return the error response if a role based timeout is reached, otherwise {@code null}.
     */
    private Response checkForRoleBasedTimeout(Context context) {
        final KeycloakSession session = context.getSession();

        try {
            final String refreshTokenString = context.getFormParams().getFirst("refresh_token");

            // Fail-open: if not a refresh request, do nothing.
            if (refreshTokenString == null) {
                return null;
            }

            // Only trust refresh tokens with a valid signature issued to the authenticated client.
            // Other tokens are rejected by super.process().
            final RefreshToken token = session.tokens().decode(refreshTokenString, RefreshToken.class);
            if (!isRefreshTokenOfClient(token, context.getClient())) {
                return null;
            }

            final RealmModel realm = session.getContext().getRealm();
            final UserSessionModel userSession = session.sessions().getUserSession(realm, token.getSessionId());
            if (userSession == null) {
                return null;
            }
            final UserModel user = userSession.getUser();

            final boolean shouldLogout = getAllRelevantConfigs(realm)
                    .anyMatch(rawConfig -> isTimeoutReached(
                            user,
                            token.getIat(),
                            currentTime(),
                            parseConfig(rawConfig, ROLE_IDLE_TIMEOUTS),
                            parseConfig(rawConfig, ROLE_MAX_TIMEOUTS),
                            userSession.getStarted()));

            if (shouldLogout) {
                logger.debugf(
                        "Role-based timeout triggered for user '%s' after refresh. Terminating session %s.",
                        user.getUsername(), userSession.getId());
                context.getSession().sessions().removeUserSession(context.getRealm(), userSession);

                context.getEvent()
                        .detail(Details.REASON, "role_based_timeout")
                        .user(user)
                        .error(SESSION_EXPIRED);

                return context.getCors().add(Response.status(Response.Status.BAD_REQUEST)
                        .entity(new OAuth2ErrorRepresentation(OAuthErrorException.INVALID_GRANT,
                                "Session expired due to role-based timeout"))
                        .type(MediaType.APPLICATION_JSON_TYPE));
            }
        }
        catch (Exception e) {
            logger.warn("Failed to check timeout during refresh event", e);
        }
        return null;
    }

    private static boolean isRefreshTokenOfClient(RefreshToken token, ClientModel client) {
        return token != null
                && (TOKEN_TYPE_REFRESH.equals(token.getType()) || TOKEN_TYPE_OFFLINE.equals(token.getType()))
                && client != null
                && client.getClientId().equals(token.getIssuedFor());
    }

    private Stream<Map<String, String>> getAllRelevantConfigs(RealmModel realm) {
        return realm.getAuthenticatorConfigsStream()
                // We check if this config belongs to an execution that uses our Authenticator
                // This requires looking up the execution associated with the config
                .filter(config -> realm.getAuthenticationFlowsStream()
                        .flatMap(flow -> realm.getAuthenticationExecutionsStream(flow.getId()))
                        .filter(exec -> !DISABLED.equals(exec.getRequirement()))
                        .anyMatch(exec -> config.getId().equals(exec.getAuthenticatorConfig())
                                && RoleBasedTimeoutAuthenticatorFactory.PROVIDER_ID.equals(exec.getAuthenticator())))
                .map(AuthenticatorConfigModel::getConfig)
                .filter(config -> config != null && !config.isEmpty());
    }

}
