package com.vipersnap.backend.config.oauth2;

import com.vipersnap.backend.config.jwt.JwtUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriComponentsBuilder;

import jakarta.servlet.http.HttpServletRequest; // <-- Đã đổi từ javax.servlet
import jakarta.servlet.http.HttpServletResponse; // <-- Đã đổi từ javax.servlet
import java.io.IOException;

@Component
public class CustomOAuth2SuccessHandler extends SimpleUrlAuthenticationSuccessHandler {

    @Autowired
    private JwtUtils jwtUtils;

    @Value("${app.oauth2.authorizedRedirectUris}")
    private String redirectUri;

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication) throws IOException {

        // 1. Lấy user đã được xác thực
        CustomOAuth2User oauth2User = (CustomOAuth2User) authentication.getPrincipal();

        // 2. Tạo JWT
        // Sử dụng email của người dùng để tạo JWT
        String token = jwtUtils.generateToken(oauth2User.getEmail());

        // 3. Chuyển hướng (Redirect) về Frontend kèm theo JWT
        String targetUrl = UriComponentsBuilder.fromUriString(redirectUri)
                .queryParam("token", token)
                .build().toUriString();

        // Thực hiện chuyển hướng (Đây là hành vi Servlet tiêu chuẩn)
        getRedirectStrategy().sendRedirect(request, response, targetUrl);
    }
}