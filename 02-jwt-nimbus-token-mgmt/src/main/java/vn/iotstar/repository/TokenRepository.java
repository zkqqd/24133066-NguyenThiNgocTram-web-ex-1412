package vn.iotstar.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import vn.iotstar.entity.Token;

import java.util.List;
import java.util.Optional;

@Repository
public interface TokenRepository extends JpaRepository<Token, Long> {

    Optional<Token> findByJti(String jti);

    Optional<Token> findByToken(String token);

    @Query("SELECT t FROM Token t WHERE t.user.id = :userId AND t.revoked = false AND t.expired = false")
    List<Token> findAllValidTokensByUser(@Param("userId") Integer userId);

    List<Token> findAllByUserIdOrderByCreatedAtDesc(Integer userId);
}
