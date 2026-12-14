package vn.iotstar.configs;

import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;
import vn.iotstar.entity.User;
import vn.iotstar.repository.UserRepository;

@Configuration
public class DataInitializer {

    @Bean
    CommandLineRunner seedDefaultUser(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        return args -> {
            String demoEmail = "junghope661@gmail.com";
            if (!userRepository.existsByEmail(demoEmail)) {
                User demo = new User();
                demo.setFullName("Nguyễn Thị Ngọc Trâm");
                demo.setEmail(demoEmail);
                demo.setPassword(passwordEncoder.encode("123456"));
                demo.setImages("/images/default-avatar.svg");
                userRepository.save(demo);
            }
        };
    }
}
