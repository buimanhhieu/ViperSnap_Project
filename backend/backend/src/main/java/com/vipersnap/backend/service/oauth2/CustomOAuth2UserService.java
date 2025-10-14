package com.vipersnap.backend.service.oauth2;

import com.vipersnap.backend.config.oauth2.CustomOAuth2User;
import com.vipersnap.backend.entity.AuthProvider;
import com.vipersnap.backend.entity.User;
import com.vipersnap.backend.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.oauth2.core.OAuth2Error; // <-- Cần import
import org.springframework.stereotype.Service;

import java.util.Optional;

@Service
public class CustomOAuth2UserService extends DefaultOAuth2UserService {

    @Autowired
    private UserRepository userRepository;

    @Override
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        OAuth2User oAuth2User = super.loadUser(userRequest);

        try {
            return processOAuth2User(userRequest, oAuth2User);
        } catch (IllegalStateException ex) {
            // 1. Xử lý lỗi nghiệp vụ: Email đã tồn tại với provider khác.
            // Sử dụng constructor chuẩn: (OAuth2Error error, String message)
            OAuth2Error oauth2Error = new OAuth2Error("account_exists_with_different_provider", ex.getMessage(), null);
            throw new OAuth2AuthenticationException(oauth2Error, ex.getMessage());
        } catch (Exception ex) {
            // 2. Bắt các lỗi hệ thống/runtime không mong muốn (DB, kết nối, v.v.)
            // Sử dụng constructor: (String message, Throwable cause) - Sẽ không còn lỗi nếu thư viện ổn định.
            // Nếu vẫn lỗi: Chúng ta chuyển sang phương án an toàn nhất: (OAuth2Error error, String message)

            // 👇 PHƯƠNG ÁN AN TOÀN NHẤT ĐỂ TRÁNH LỖI BIÊN DỊCH
            OAuth2Error oauth2Error = new OAuth2Error("server_error", "An unexpected error occurred: " + ex.getMessage(), null);
            throw new OAuth2AuthenticationException(oauth2Error, ex.getMessage());
        }
    }

    private OAuth2User processOAuth2User(OAuth2UserRequest userRequest, OAuth2User oAuth2User) {
        String provider = userRequest.getClientRegistration().getRegistrationId(); // "facebook"
        AuthProvider authProvider = AuthProvider.valueOf(provider.toUpperCase());

        // Lấy thông tin cần thiết từ Facebook (attributes)
        String email = oAuth2User.getAttribute("email");
        String name = oAuth2User.getAttribute("name");
        String providerId = oAuth2User.getName(); // ID của user trên Facebook

        Optional<User> userOptional = userRepository.findByEmail(email);
        User user;

        if (userOptional.isPresent()) {
            user = userOptional.get();
            // Kiểm tra provider
            if (!user.getProvider().equals(authProvider)) {
                // Ném ra IllegalStateException để được bắt ở khối catch bên ngoài
                throw new IllegalStateException("Email already in use with " + user.getProvider() + " account.");
            }
            // TODO: Cập nhật thông tin user (tên, etc.) nếu cần
        } else {
            // Đăng ký user mới
            user = registerNewOAuth2User(authProvider, providerId, email, name);
        }

        // Trả về CustomOAuth2User
        return new CustomOAuth2User(user, oAuth2User.getAttributes());
    }

    private User registerNewOAuth2User(AuthProvider authProvider, String providerId, String email, String name) {
        User user = new User();
        user.setProvider(authProvider);
        user.setProviderId(providerId);
        user.setEmail(email);
        user.setName(name);
        // Lưu ý: Không đặt mật khẩu cho OAuth2 user
        // TODO: Thiết lập các trường khác như role, enabled, v.v.

        return userRepository.save(user);
    }
}