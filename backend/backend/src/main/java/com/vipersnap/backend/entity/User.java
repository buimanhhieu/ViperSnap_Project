package com.vipersnap.backend.entity;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;
import lombok.Builder;

import java.time.LocalDate;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
@Entity
@Table(name = "users")
public class User {
    @Id
    private String id;

    @Column(nullable = false)
    private String password;

    @Enumerated(EnumType.STRING)
    private AuthProvider provider;
    private String providerId;

    @Column(unique = true, nullable = false)
    private String email;

    private boolean enabled;

    private String avatarUrl;

    private String name;

    private LocalDate createAt;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Role role;
}
