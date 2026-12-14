package vn.iotstar.models;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import vn.iotstar.entity.TokenType;

import java.time.LocalDateTime;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class TokenInfoResponse {
    private Long id;
    private String jti;
    private String tokenPreview;
    private TokenType tokenType;
    private String status;
    private boolean revoked;
    private boolean expired;
    private boolean current;
    private LocalDateTime createdAt;
    private LocalDateTime expiresAt;
    private LocalDateTime revokedAt;
    private String deviceInfo;
}
