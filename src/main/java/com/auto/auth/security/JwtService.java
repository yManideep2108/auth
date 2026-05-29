package com.auto.auth.security;


import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.Date;

@Service
public class JwtService {

    // 256-bit secure key
    private static final SecretKey KEY =
            Keys.hmacShaKeyFor(
                    "myverysecuresecretkeymyverysecuresecretkey123"
                            .getBytes()
            );

    public String generateToken(
            String username,
            String role
    ) {

        return Jwts.builder()

                .setSubject(username)

                .claim("role", role)

                .setIssuedAt(new Date())

                .setExpiration(
                        new Date(
                                System.currentTimeMillis()
                                        + 1000 * 60 * 60
                        )
                )

                .signWith(
                        KEY,
                        SignatureAlgorithm.HS256
                )

                .compact();
    }


    public String extractUsername(String token) {

        return Jwts.parser()

                .verifyWith(KEY)

                .build()

                .parseSignedClaims(token)

                .getPayload()

                .getSubject();
    }

    public String extractRole(String token) {

        return Jwts.parser()

                .verifyWith(KEY)

                .build()

                .parseSignedClaims(token)

                .getPayload()

                .get("role", String.class);
    }

    public boolean isTokenValid(String token,
                                String username) {

        String extractedUsername =
                extractUsername(token);

        return extractedUsername.equals(username);
    }
}