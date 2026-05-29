package com.auto.auth.controller;

import com.auto.auth.dto.AuthResponse;
import com.auto.auth.dto.LoginRequest;
import com.auto.auth.dto.RegisterRequest;
import com.auto.auth.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;
@RestController
public class AuthController {

    @Autowired
    private AuthService authService;

    @PostMapping("/auth/register")
    public String register(
            @Valid @RequestBody RegisterRequest request
    ) {
        return authService.register(request);
    }

    @PostMapping("/auth/login")
    public AuthResponse login(
            @Valid @RequestBody LoginRequest request
    ) {
        return authService.login(request);
    }

    @GetMapping("/hello")
    public String hello() {
        return "JWT Security Working";
    }
}