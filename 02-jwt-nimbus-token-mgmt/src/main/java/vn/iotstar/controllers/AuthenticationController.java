package vn.iotstar.controllers;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import vn.iotstar.entity.TokenType;
import vn.iotstar.entity.User;
import vn.iotstar.exception.InvalidJwtException;
import vn.iotstar.exception.TokenRevokedException;
import vn.iotstar.models.*;
import vn.iotstar.repository.UserRepository;
import vn.iotstar.services.AuthenticationService;
import vn.iotstar.services.JwtService;
import vn.iotstar.services.TokenService;

import java.util.List;
import java.util.Map;

@RequestMapping("/auth")
@RestController
public class AuthenticationController {

    private final JwtService jwtService;
    private final AuthenticationService authenticationService;
    private final TokenService tokenService;
    private final UserRepository userRepository;

    public AuthenticationController(
            JwtService jwtService,
            AuthenticationService authenticationService,
            TokenService tokenService,
            UserRepository userRepository
    ) {
        this.jwtService = jwtService;
        this.authenticationService = authenticationService;
        this.tokenService = tokenService;
        this.userRepository = userRepository;
    }

    @PostMapping("/signup")
    @Transactional
    public ResponseEntity<User> register(@Valid @RequestBody RegisterUserModel registerUser) {
        User registeredUser = authenticationService.signup(registerUser);
        return ResponseEntity.ok(registeredUser);
    }

    @PostMapping(path = "/login")
    @Transactional
    public ResponseEntity<LoginResponse> authenticate(
            @Valid @RequestBody LoginUserModel loginUser,
            HttpServletRequest request
    ) {
        User authenticatedUser = authenticationService.authenticate(loginUser);
        String deviceInfo = request.getHeader("User-Agent");

        String accessToken = jwtService.generateAccessToken(authenticatedUser);
        String refreshToken = jwtService.generateRefreshToken(authenticatedUser);

        tokenService.saveToken(authenticatedUser, accessToken, TokenType.ACCESS, deviceInfo);
        tokenService.saveToken(authenticatedUser, refreshToken, TokenType.REFRESH, deviceInfo);

        LoginResponse loginResponse = LoginResponse.builder()
                .token(accessToken)
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .tokenType("Bearer")
                .expiresIn(jwtService.getExpirationTime())
                .refreshExpiresIn(jwtService.getRefreshExpirationTime())
                .build();

        return ResponseEntity.ok(loginResponse);
    }

    @PostMapping("/refresh-token")
    @Transactional
    public ResponseEntity<LoginResponse> refreshToken(
            @RequestBody(required = false) RefreshTokenRequest body,
            HttpServletRequest request
    ) {
        String refreshToken = (body != null && body.getRefreshToken() != null && !body.getRefreshToken().isBlank())
                ? body.getRefreshToken().trim()
                : extractBearerToken(request);

        if (refreshToken == null || refreshToken.isBlank()) {
            throw new IllegalArgumentException("Vui lòng cung cấp refreshToken.");
        }

        String userEmail = jwtService.extractUsername(refreshToken);
        if (!jwtService.isRefreshToken(refreshToken)) {
            throw new InvalidJwtException("Token cung cấp không phải là Refresh Token.");
        }
        if (!tokenService.isTokenActive(refreshToken)) {
            throw new TokenRevokedException("Refresh Token đã bị thu hồi hoặc hết hạn trong cơ sở dữ liệu.");
        }

        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new InvalidJwtException("Không tìm thấy người dùng tương ứng với token."));

        if (!jwtService.isTokenValid(refreshToken, user)) {
            throw new InvalidJwtException("Refresh Token không hợp lệ.");
        }

        // Refresh Token Rotation: thu hoi refresh token cu va cap cap token moi
        tokenService.revokeByTokenValue(refreshToken);

        String deviceInfo = request.getHeader("User-Agent");
        String newAccessToken = jwtService.generateAccessToken(user);
        String newRefreshToken = jwtService.generateRefreshToken(user);

        tokenService.saveToken(user, newAccessToken, TokenType.ACCESS, deviceInfo);
        tokenService.saveToken(user, newRefreshToken, TokenType.REFRESH, deviceInfo);

        LoginResponse response = LoginResponse.builder()
                .token(newAccessToken)
                .accessToken(newAccessToken)
                .refreshToken(newRefreshToken)
                .tokenType("Bearer")
                .expiresIn(jwtService.getExpirationTime())
                .refreshExpiresIn(jwtService.getRefreshExpirationTime())
                .build();

        return ResponseEntity.ok(response);
    }

    @PostMapping("/logout")
    @Transactional
    public ResponseEntity<Map<String, Object>> logout(
            @RequestBody(required = false) RefreshTokenRequest body,
            HttpServletRequest request
    ) {
        String accessToken = extractBearerToken(request);
        boolean accessRevoked = tokenService.revokeByTokenValue(accessToken);
        boolean refreshRevoked = false;
        if (body != null && body.getRefreshToken() != null && !body.getRefreshToken().isBlank()) {
            refreshRevoked = tokenService.revokeByTokenValue(body.getRefreshToken().trim());
        }

        SecurityContextHolder.clearContext();
        return ResponseEntity.ok(Map.of(
                "message", "Đăng xuất và thu hồi token thành công.",
                "accessTokenRevoked", accessRevoked,
                "refreshTokenRevoked", refreshRevoked
        ));
    }

    @PostMapping("/revoke")
    @Transactional
    public ResponseEntity<Map<String, Object>> revokeToken(@RequestBody RevokeTokenRequest revokeRequest) {
        User currentUser = getCurrentUser();
        if (revokeRequest.getTokenId() != null) {
            tokenService.revokeById(revokeRequest.getTokenId(), currentUser);
            return ResponseEntity.ok(Map.of(
                    "message", "Đã thu hồi token #" + revokeRequest.getTokenId() + " trong cơ sở dữ liệu."
            ));
        }
        if (revokeRequest.getToken() != null && !revokeRequest.getToken().isBlank()) {
            boolean revoked = tokenService.revokeByTokenValue(revokeRequest.getToken().trim());
            if (!revoked) {
                throw new IllegalArgumentException("Không tìm thấy token trong cơ sở dữ liệu.");
            }
            return ResponseEntity.ok(Map.of("message", "Đã thu hồi token thành công."));
        }
        throw new IllegalArgumentException("Cần truyền tokenId hoặc token để thu hồi.");
    }

    @PostMapping("/revoke-all")
    @Transactional
    public ResponseEntity<Map<String, Object>> revokeAllTokens() {
        User currentUser = getCurrentUser();
        int count = tokenService.revokeAllValidTokens(currentUser);
        return ResponseEntity.ok(Map.of(
                "message", "Đã thu hồi toàn bộ " + count + " token đang hoạt động của tài khoản.",
                "revokedCount", count
        ));
    }

    @GetMapping("/tokens")
    public ResponseEntity<List<TokenInfoResponse>> getMyTokens(HttpServletRequest request) {
        User currentUser = getCurrentUser();
        String accessToken = extractBearerToken(request);
        String currentJti = accessToken != null ? jwtService.extractJti(accessToken) : null;
        return ResponseEntity.ok(tokenService.getTokensForUser(currentUser, currentJti));
    }

    private User getCurrentUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return (User) authentication.getPrincipal();
    }

    private String extractBearerToken(HttpServletRequest request) {
        String authHeader = request.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return authHeader.substring(7);
        }
        return null;
    }
}
