package com.auto.auth.service;


import com.auto.auth.dto.AuthResponse;
import com.auto.auth.dto.LoginRequest;
import com.auto.auth.dto.RegisterRequest;
import com.auto.auth.entity.User;
import com.auto.auth.repo.UserRepository;
import com.auto.auth.security.JwtService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;



@Service
public class AuthService {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtService jwtService;

    public String register(RegisterRequest request) {

        User user = new User();

        user.setUsername(request.getUsername());

        // 🔥 IMPORTANT
        user.setPassword(
                passwordEncoder.encode(request.getPassword())
        );

        user.setRole(request.getRole());

        userRepository.save(user);

        return "User registered successfully";
    }

    public AuthResponse login(
            LoginRequest request
    ) {

        User user = userRepository
                .findByUsername(request.getUsername())
                .orElseThrow(() ->
                        new RuntimeException("Invalid username")
                );

        // password compare
        boolean matches =
                passwordEncoder.matches(
                        request.getPassword(),
                        user.getPassword()
                );

        if (!matches) {
            throw new RuntimeException("Invalid password");
        }

        // generate JWT
        String token =
                jwtService.generateToken(
                        user.getUsername(),
                        user.getRole().name()
                );

        return new AuthResponse(token);
    }
}