package vn.iotstar.services;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.TokenType;
import vn.iotstar.entity.User;
import vn.iotstar.models.TokenInfoResponse;
import vn.iotstar.repository.TokenRepository;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Date;
import java.util.List;
import java.util.Optional;

@Service
public class TokenService {

    private final TokenRepository tokenRepository;
    private final JwtService jwtService;

    public TokenService(TokenRepository tokenRepository, JwtService jwtService) {
        this.tokenRepository = tokenRepository;
        this.jwtService = jwtService;
    }

    @Transactional
    public Token saveToken(User user, String jwtToken, TokenType tokenType, String deviceInfo) {
        String jti = jwtService.extractJti(jwtToken);
        Date expDate = jwtService.extractExpiration(jwtToken);
        LocalDateTime expiresAt = LocalDateTime.ofInstant(
                Instant.ofEpochMilli(expDate.getTime()),
                ZoneId.systemDefault()
        );

        String trimmedDevice = deviceInfo != null && deviceInfo.length() > 250
                ? deviceInfo.substring(0, 250)
                : (deviceInfo != null ? deviceInfo : "Web Client");

        Token token = Token.builder()
                .jti(jti)
                .token(jwtToken)
                .tokenType(tokenType)
                .revoked(false)
                .expired(false)
                .createdAt(LocalDateTime.now())
                .expiresAt(expiresAt)
                .deviceInfo(trimmedDevice)
                .user(user)
                .build();

        return tokenRepository.save(token);
    }

    public boolean isTokenActive(String jwtToken) {
        String jti = jwtService.extractJti(jwtToken);
        Optional<Token> storedOpt = tokenRepository.findByJti(jti);
        if (storedOpt.isEmpty()) {
            return false;
        }
        Token stored = storedOpt.get();
        return !stored.isRevoked()
                && !stored.isExpired()
                && stored.getExpiresAt().isAfter(LocalDateTime.now());
    }

    @Transactional
    public boolean revokeByTokenValue(String jwtToken) {
        if (jwtToken == null || jwtToken.isBlank()) {
            return false;
        }
        Optional<Token> tokenOpt = tokenRepository.findByToken(jwtToken);
        if (tokenOpt.isEmpty()) {
            try {
                String jti = jwtService.extractJti(jwtToken);
                tokenOpt = tokenRepository.findByJti(jti);
            } catch (Exception ignored) {
                return false;
            }
        }
        if (tokenOpt.isEmpty()) {
            return false;
        }
        Token stored = tokenOpt.get();
        stored.setRevoked(true);
        stored.setExpired(true);
        stored.setRevokedAt(LocalDateTime.now());
        tokenRepository.save(stored);
        return true;
    }

    @Transactional
    public void revokeById(Long tokenId, User owner) {
        Token stored = tokenRepository.findById(tokenId)
                .orElseThrow(() -> new IllegalArgumentException("Không tìm thấy token với ID: " + tokenId));
        if (!stored.getUser().getId().equals(owner.getId())) {
            throw new AccessDeniedException("Bạn không có quyền thu hồi token của người dùng khác.");
        }
        if (!stored.isRevoked()) {
            stored.setRevoked(true);
            stored.setExpired(true);
            stored.setRevokedAt(LocalDateTime.now());
            tokenRepository.save(stored);
        }
    }

    @Transactional
    public int revokeAllValidTokens(User user) {
        List<Token> validTokens = tokenRepository.findAllValidTokensByUser(user.getId());
        if (validTokens.isEmpty()) {
            return 0;
        }
        LocalDateTime now = LocalDateTime.now();
        validTokens.forEach(t -> {
            t.setRevoked(true);
            t.setExpired(true);
            t.setRevokedAt(now);
        });
        tokenRepository.saveAll(validTokens);
        return validTokens.size();
    }

    @Transactional(readOnly = true)
    public List<TokenInfoResponse> getTokensForUser(User user, String currentAccessJti) {
        LocalDateTime now = LocalDateTime.now();
        return tokenRepository.findAllByUserIdOrderByCreatedAtDesc(user.getId())
                .stream()
                .map(t -> {
                    boolean timeExpired = t.getExpiresAt().isBefore(now);
                    String status;
                    if (t.isRevoked()) {
                        status = "REVOKED";
                    } else if (t.isExpired() || timeExpired) {
                        status = "EXPIRED";
                    } else {
                        status = "ACTIVE";
                    }
                    return TokenInfoResponse.builder()
                            .id(t.getId())
                            .jti(t.getJti())
                            .tokenPreview(maskToken(t.getToken()))
                            .tokenType(t.getTokenType())
                            .status(status)
                            .revoked(t.isRevoked())
                            .expired(t.isExpired() || timeExpired)
                            .current(currentAccessJti != null && currentAccessJti.equals(t.getJti()))
                            .createdAt(t.getCreatedAt())
                            .expiresAt(t.getExpiresAt())
                            .revokedAt(t.getRevokedAt())
                            .deviceInfo(t.getDeviceInfo())
                            .build();
                })
                .toList();
    }

    private String maskToken(String token) {
        if (token == null || token.length() <= 36) {
            return token;
        }
        return token.substring(0, 20) + "..." + token.substring(token.length() - 12);
    }
}
