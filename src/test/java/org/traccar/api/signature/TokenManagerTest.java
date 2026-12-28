package org.traccar.api.signature;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.commons.codec.binary.Base64;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.traccar.config.Config;
import org.traccar.config.Keys;
import org.traccar.helper.model.UserUtil;
import org.traccar.model.User;
import org.traccar.storage.Storage;

import java.util.Date;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class TokenManagerTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    private CryptoManager cryptoManager;
    private Storage storage;
    private User user;

    @BeforeEach
    public void setUp() throws Exception {
        cryptoManager = mock(CryptoManager.class);
        when(cryptoManager.sign(any())).thenAnswer(invocation -> invocation.getArgument(0));
        when(cryptoManager.verify(any())).thenAnswer(invocation -> invocation.getArgument(0));

        user = new User();
        user.setId(1);
        storage = mock(Storage.class);
        when(storage.getObject(eq(User.class), any())).thenReturn(user);
    }

    private TokenManager createTokenManager(boolean invalidateOnPasswordChange) {
        Config config = new Config();
        config.setString(Keys.WEB_INVALIDATE_TOKENS_ON_PASSWORD_CHANGE, String.valueOf(invalidateOnPasswordChange));
        return new TokenManager(config, objectMapper, cryptoManager, storage);
    }

    private static Date shift(Date date, long millis) {
        return new Date(date.getTime() + millis);
    }

    @Test
    public void testGeneratedTokenHasLoginTime() throws Exception {
        TokenManager tokenManager = createTokenManager(true);
        long before = System.currentTimeMillis();
        String token = tokenManager.generateToken(user.getId(), null, TokenPurpose.ACCESS);

        Date loginTime = tokenManager.decodeToken(token).getLoginTime();
        assertNotNull(loginTime);
        assertTrue(loginTime.getTime() >= before && loginTime.getTime() <= System.currentTimeMillis());
    }

    @Test
    public void testTokenAcceptedWithoutPasswordChange() throws Exception {
        TokenManager tokenManager = createTokenManager(true);
        String token = tokenManager.generateToken(user.getId(), null, TokenPurpose.ACCESS);

        assertEquals(user.getId(), tokenManager.verifyToken(token, TokenPurpose.ACCESS).getUserId());
    }

    @Test
    public void testTokenRejectedAfterPasswordChange() throws Exception {
        TokenManager tokenManager = createTokenManager(true);
        String token = tokenManager.generateToken(user.getId(), null, TokenPurpose.ACCESS);
        Date loginTime = tokenManager.decodeToken(token).getLoginTime();

        user.setPasswordChanged(shift(loginTime, 1000));

        SecurityException e = assertThrows(
                SecurityException.class, () -> tokenManager.verifyToken(token, TokenPurpose.ACCESS));
        assertEquals("Token has been invalidated", e.getMessage());
    }

    @Test
    public void testNewTokenAcceptedAfterPasswordChange() throws Exception {
        TokenManager tokenManager = createTokenManager(true);
        String token = tokenManager.generateToken(user.getId(), null, TokenPurpose.ACCESS);
        Date loginTime = tokenManager.decodeToken(token).getLoginTime();

        user.setPasswordChanged(shift(loginTime, -1000));

        assertEquals(user.getId(), tokenManager.verifyToken(token, TokenPurpose.ACCESS).getUserId());
    }

    @Test
    public void testPasswordResetTokenCannotBeReused() throws Exception {
        TokenManager tokenManager = createTokenManager(true);
        String token = tokenManager.generateToken(user.getId(), null, TokenPurpose.PASSWORD);
        Date loginTime = tokenManager.decodeToken(token).getLoginTime();

        assertEquals(user.getId(), tokenManager.verifyToken(token, TokenPurpose.PASSWORD).getUserId());

        user.setPasswordChanged(shift(loginTime, 1000));

        assertThrows(SecurityException.class, () -> tokenManager.verifyToken(token, TokenPurpose.PASSWORD));
    }

    @Test
    public void testLegacyTokenWithoutIssueTime() throws Exception {
        TokenManager tokenManager = createTokenManager(true);
        Date expiration = new Date(System.currentTimeMillis() + 60_000);
        String token = Base64.encodeBase64URLSafeString(objectMapper.writeValueAsBytes(
                Map.of("i", 5, "u", user.getId(), "e", expiration.getTime())));

        assertNull(tokenManager.decodeToken(token).getLoginTime());
        assertEquals(user.getId(), tokenManager.verifyToken(token, TokenPurpose.ACCESS).getUserId());

        user.setPasswordChanged(new Date());

        assertThrows(SecurityException.class, () -> tokenManager.verifyToken(token, TokenPurpose.ACCESS));
    }

    @Test
    public void testTokenAcceptedWhenFeatureDisabled() throws Exception {
        TokenManager tokenManager = createTokenManager(false);
        String token = tokenManager.generateToken(user.getId(), null, TokenPurpose.ACCESS);
        Date loginTime = tokenManager.decodeToken(token).getLoginTime();

        user.setPasswordChanged(shift(loginTime, 1000));

        assertEquals(user.getId(), tokenManager.verifyToken(token, TokenPurpose.ACCESS).getUserId());
    }

    @Test
    public void testDerivedTokenKeepsOriginalLoginTime() throws Exception {
        TokenManager tokenManager = createTokenManager(true);
        Date originalLogin = new Date(System.currentTimeMillis() - 60_000);
        String token = tokenManager.generateToken(user.getId(), null, TokenPurpose.ACCESS, originalLogin);

        assertEquals(originalLogin, tokenManager.decodeToken(token).getLoginTime());
    }

    @Test
    public void testReissuedTokenCannotOutlivePasswordChange() throws Exception {
        TokenManager tokenManager = createTokenManager(true);
        Date stolenLogin = new Date(System.currentTimeMillis() - 60_000);
        String stolen = tokenManager.generateToken(user.getId(), null, TokenPurpose.ACCESS, stolenLogin);

        // attacker keeps re-issuing tokens from the stolen one, as POST /api/session/token does
        String latest = stolen;
        for (int i = 0; i < 5; i++) {
            Date inherited = tokenManager.verifyToken(latest, TokenPurpose.ACCESS).getLoginTime();
            latest = tokenManager.generateToken(user.getId(), null, TokenPurpose.ACCESS, inherited);
        }
        UserUtil.markPasswordChanged(user);

        String finalToken = latest;
        assertThrows(SecurityException.class, () -> tokenManager.verifyToken(finalToken, TokenPurpose.ACCESS));
    }

    @Test
    public void testTokenFromSameSecondRejected() throws Exception {
        TokenManager tokenManager = createTokenManager(true);
        String token = tokenManager.generateToken(user.getId(), null, TokenPurpose.ACCESS);
        UserUtil.markPasswordChanged(user);

        assertThrows(SecurityException.class, () -> tokenManager.verifyToken(token, TokenPurpose.ACCESS));
    }

}
