package com.inventage.keycloak.timeout;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.representations.AccessTokenResponse;
import org.keycloak.representations.idm.EventRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.keycloak.testframework.annotations.InjectRealm;
import org.keycloak.testframework.annotations.KeycloakIntegrationTest;
import org.keycloak.testframework.injection.LifeCycle;
import org.keycloak.testframework.realm.ManagedRealm;
import org.keycloak.testframework.server.KeycloakServerConfig;
import org.keycloak.testframework.server.KeycloakServerConfigBuilder;
import org.keycloak.util.JsonSerialization;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.stream.Collectors.joining;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Integration test running the extension in a default Keycloak distribution using the Keycloak test framework.
 * <p>
 * The realm configures for users with the realm role {@code short-session} a max session timeout of 3 seconds
 * and an idle timeout of 1 hour.
 * </p>
 * see https://github.com/keycloak/keycloak/tree/main/test-framework/docs
 */
@KeycloakIntegrationTest(config = RoleBasedTimeoutIntegrationTest.ServerConfig.class)
public class RoleBasedTimeoutIntegrationTest {

    private static final String CLIENT_ID = "test-app";
    private static final String CLIENT_SECRET = "test-secret";
    private static final String REDIRECT_URI = "http://127.0.0.1/callback";
    private static final String PASSWORD = "password";
    private static final long WAIT_BEYOND_MAX_TIMEOUT_MS = 4_500;

    @InjectRealm(fromJson = "/role-based-timeout-realm.json", lifecycle = LifeCycle.CLASS)
    ManagedRealm realm;

    private final HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

    @BeforeEach
    public void logoutAllUsers() {
        realm.admin().logoutAll();
    }

    @Test
    public void refresh_after_role_based_timeout_is_rejected_and_session_removed() throws Exception {
        // given
        final String username = "short-session-user";
        final AccessTokenResponse tokens = passwordGrant(username);
        assertEquals(1, userSessions(username).size());

        // when
        Thread.sleep(WAIT_BEYOND_MAX_TIMEOUT_MS);
        final HttpResponse<String> refresh = refreshGrant(tokens.getRefreshToken());

        // then
        assertEquals(400, refresh.statusCode(), refresh.body());
        assertTrue(refresh.body().contains("invalid_grant"), refresh.body());
        assertTrue(userSessions(username).isEmpty(), "user session must be removed after a role based timeout");
        final List<EventRepresentation> errors = realm.admin()
                .getEvents(null, null, userId(username), null, null, null, null, null);
        assertTrue(errors.stream().anyMatch(e -> "REFRESH_TOKEN_ERROR".equals(e.getType())
                        && "session_expired".equals(e.getError())
                        && "role_based_timeout".equals(e.getDetails().get("reason"))),
                "REFRESH_TOKEN_ERROR event with reason role_based_timeout expected, got: " + errors.stream().map(e -> e.getType() + " " + e.getError() + " " + e.getDetails()).toList());
    }

    @Test
    public void refresh_without_timeout_role_is_not_affected() throws Exception {
        // given
        final String username = "regular-user";
        final AccessTokenResponse tokens = passwordGrant(username);

        // when
        Thread.sleep(WAIT_BEYOND_MAX_TIMEOUT_MS);
        final HttpResponse<String> refresh = refreshGrant(tokens.getRefreshToken());

        // then
        assertEquals(200, refresh.statusCode(), refresh.body());
        assertEquals(1, userSessions(username).size());
    }

    @Test
    public void refresh_with_forged_refresh_token_is_ignored() throws Exception {
        // given - a valid session of the user with the timeout role, and an unsigned token carrying its session id
        final String username = "short-session-user";
        final AccessTokenResponse tokens = passwordGrant(username);
        final String sessionId = userSessions(username).get(0).get("id");
        final String forgedRefreshToken = unsignedJwt(Map.of("iat", 1, "sid", sessionId, "typ", "Refresh"));

        // when
        final HttpResponse<String> refresh = refreshGrant(forgedRefreshToken);

        // then - rejected by Keycloak, but the session of the user must survive
        assertEquals(400, refresh.statusCode(), refresh.body());
        assertEquals(1, userSessions(username).size(), "forged token must not terminate the session");
        assertEquals(200, refreshGrant(tokens.getRefreshToken()).statusCode());
    }

    @Test
    public void refresh_with_access_token_is_ignored() throws Exception {
        // given - a validly signed token of the session, which is not a refresh token
        final String username = "short-session-user";
        final AccessTokenResponse tokens = passwordGrant(username);
        Thread.sleep(WAIT_BEYOND_MAX_TIMEOUT_MS);

        // when
        final HttpResponse<String> refresh = refreshGrant(tokens.getToken());

        // then - rejected by Keycloak, only a refresh token may trigger the removal of the session
        assertEquals(400, refresh.statusCode(), refresh.body());
        assertEquals(1, userSessions(username).size(), "access token must not terminate the session");
    }

    @Test
    public void browser_sso_after_role_based_timeout_shows_info_page_and_removes_session() throws Exception {
        // given
        final String username = "short-session-user";
        final Browser browser = new Browser();
        browser.login(username);
        assertEquals(1, userSessions(username).size());
        assertTrue(browser.authorize().headers().firstValue("Location").orElse("").contains("code="),
                "SSO within the timeout must issue a code");

        // when
        Thread.sleep(WAIT_BEYOND_MAX_TIMEOUT_MS);
        final HttpResponse<String> afterTimeout = browser.authorize();

        // then
        assertEquals(200, afterTimeout.statusCode(), afterTimeout.body());
        assertTrue(afterTimeout.body().contains("your session has ended"), afterTimeout.body());
        assertTrue(userSessions(username).isEmpty(), "user session must be removed after a role based timeout");
    }

    @Test
    public void browser_sso_after_role_based_idle_timeout_shows_info_page_and_removes_session() throws Exception {
        // given
        final String username = "short-idle-user";
        final Browser browser = new Browser();
        browser.login(username);

        // when
        Thread.sleep(WAIT_BEYOND_MAX_TIMEOUT_MS);
        final HttpResponse<String> afterTimeout = browser.authorize();

        // then
        assertEquals(200, afterTimeout.statusCode(), afterTimeout.body());
        assertTrue(afterTimeout.body().contains("your session has ended"), afterTimeout.body());
        assertTrue(userSessions(username).isEmpty(), "user session must be removed after a role based idle timeout");
    }

    @Test
    public void refresh_after_role_based_idle_timeout_is_rejected_and_session_removed() throws Exception {
        // given
        final String username = "short-idle-user";
        final AccessTokenResponse tokens = passwordGrant(username);

        // when
        Thread.sleep(WAIT_BEYOND_MAX_TIMEOUT_MS);
        final HttpResponse<String> refresh = refreshGrant(tokens.getRefreshToken());

        // then
        assertEquals(400, refresh.statusCode(), refresh.body());
        assertTrue(userSessions(username).isEmpty(), "user session must be removed after a role based idle timeout");
    }

    @Test
    public void browser_sso_without_timeout_role_is_not_affected() throws Exception {
        // given
        final String username = "regular-user";
        final Browser browser = new Browser();
        browser.login(username);

        // when
        Thread.sleep(WAIT_BEYOND_MAX_TIMEOUT_MS);
        final HttpResponse<String> afterWait = browser.authorize();

        // then
        assertEquals(302, afterWait.statusCode(), afterWait.body());
        assertTrue(afterWait.headers().firstValue("Location").orElse("").contains("code="));
    }

    // --- helpers ---

    private AccessTokenResponse passwordGrant(String username) throws IOException, InterruptedException {
        final HttpResponse<String> response = post(tokenEndpoint(), Map.of(
                "grant_type", "password",
                "client_id", CLIENT_ID,
                "client_secret", CLIENT_SECRET,
                "username", username,
                "password", PASSWORD,
                "scope", "openid"), Map.of());
        assertEquals(200, response.statusCode(), response.body());
        final AccessTokenResponse tokens = JsonSerialization.readValue(response.body(), AccessTokenResponse.class);
        assertNotNull(tokens.getRefreshToken());
        return tokens;
    }

    private HttpResponse<String> refreshGrant(String refreshToken) throws IOException, InterruptedException {
        return post(tokenEndpoint(), Map.of(
                "grant_type", "refresh_token",
                "client_id", CLIENT_ID,
                "client_secret", CLIENT_SECRET,
                "refresh_token", refreshToken), Map.of());
    }

    private List<Map<String, String>> userSessions(String username) {
        return realm.admin().users().get(userId(username)).getUserSessions().stream()
                .map(s -> Map.of("id", s.getId()))
                .toList();
    }

    private String userId(String username) {
        final List<UserRepresentation> users = realm.admin().users().search(username, true);
        assertEquals(1, users.size());
        return users.get(0).getId();
    }

    private String tokenEndpoint() {
        return realm.getBaseUrl() + "/protocol/openid-connect/token";
    }

    private HttpResponse<String> post(String url, Map<String, String> form, Map<String, String> headers)
            throws IOException, InterruptedException {
        final HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form.entrySet().stream()
                        .map(e -> URLEncoder.encode(e.getKey(), UTF_8) + "=" + URLEncoder.encode(e.getValue(), UTF_8))
                        .collect(joining("&"))));
        headers.forEach(request::header);
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String unsignedJwt(Map<String, Object> claims) throws IOException {
        final java.util.Base64.Encoder encoder = java.util.Base64.getUrlEncoder().withoutPadding();
        return encoder.encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(UTF_8)) + "."
                + encoder.encodeToString(JsonSerialization.writeValueAsBytes(claims)) + ".";
    }

    /**
     * Minimal browser emulation keeping the Keycloak cookies. The JDK cookie handler is not used, as it does not send
     * cookies flagged as {@code Secure} over http, which Keycloak sets for localhost.
     */
    private class Browser {

        private final Map<String, String> cookies = new LinkedHashMap<>();

        void login(String username) throws IOException, InterruptedException {
            final HttpResponse<String> loginPage = authorize();
            assertEquals(200, loginPage.statusCode(), loginPage.body());
            final Matcher action = Pattern.compile("action=\"([^\"]+)\"").matcher(loginPage.body());
            assertTrue(action.find(), loginPage.body());
            final HttpResponse<String> response = post(action.group(1).replace("&amp;", "&"),
                    Map.of("username", username, "password", PASSWORD), Map.of("Cookie", cookieHeader()));
            storeCookies(response);
            assertEquals(302, response.statusCode(), response.body());
            assertTrue(response.headers().firstValue("Location").orElse("").contains("code="));
        }

        HttpResponse<String> authorize() throws IOException, InterruptedException {
            final String url = realm.getBaseUrl() + "/protocol/openid-connect/auth"
                    + "?client_id=" + CLIENT_ID
                    + "&response_type=code"
                    + "&scope=openid"
                    + "&redirect_uri=" + URLEncoder.encode(REDIRECT_URI, UTF_8);
            final HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url)).GET();
            if (!cookies.isEmpty()) {
                request.header("Cookie", cookieHeader());
            }
            final HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
            storeCookies(response);
            return response;
        }

        private void storeCookies(HttpResponse<?> response) {
            for (String setCookie : response.headers().allValues("Set-Cookie")) {
                final String nameValue = setCookie.split(";", 2)[0];
                final String[] parts = nameValue.split("=", 2);
                final boolean expired = parts.length < 2 || parts[1].isEmpty() || setCookie.contains("Max-Age=0");
                if (expired) {
                    cookies.remove(parts[0]);
                } else {
                    cookies.put(parts[0], parts[1]);
                }
            }
            assertFalse(cookies.containsKey(null));
        }

        private String cookieHeader() {
            return cookies.entrySet().stream().map(e -> e.getKey() + "=" + e.getValue()).collect(joining("; "));
        }
    }

    static class ServerConfig implements KeycloakServerConfig {
        @Override
        public KeycloakServerConfigBuilder configure(KeycloakServerConfigBuilder config) {
            return config.dependencyCurrentProject();
        }
    }
}
