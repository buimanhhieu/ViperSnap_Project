package com.vipersnap.backend.config.oauth2;
import com.vipersnap.backend.entity.User;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.user.OAuth2User;

import java.util.Collection;
import java.util.List;
import java.util.Map;

public class CustomOAuth2User implements OAuth2User {

    private final User user;
    private final Map<String, Object> attributes;
    private final Collection<? extends GrantedAuthority> authorities;

    public CustomOAuth2User(User user, Map<String, Object> attributes) {
        this.user = user;
        this.attributes = attributes;
        // Gán quyền hạn (Authority) từ User Entity
        this.authorities = List.of(new SimpleGrantedAuthority("ROLE_" + user.getRole().name()));
    }

    @Override
    public Map<String, Object> getAttributes() {
        return attributes;
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return authorities;
    }

    @Override
    // Phương thức này thường trả về ID của User trên hệ thống OAuth2 (Facebook ID)
    public String getName() {
        return user.getProviderId();
    }

    // Phương thức custom để lấy entity User của bạn (rất quan trọng cho JWT)
    public User getUser() {
        return user;
    }

    // Phương thức custom để lấy email (cần thiết cho JwtUtils)
    public String getEmail() {
        return user.getEmail();
    }
}