Phần 1 - Phân tích logic
Mặc dù ứng dụng đã sử dụng Spring Security nhưng tài khoản user vẫn có thể truy cập được đường dẫn /admin/orders sau khi đăng nhập. Nguyên nhân là do cấu hình hiện tại chỉ kiểm tra người dùng đã được xác thực hay chưa mà chưa thực hiện kiểm tra vai trò của người dùng.

Trong cấu hình SecurityFilterChain, đường dẫn / được cho phép truy cập công khai thông qua permitAll(). Sau đó, tất cả các request còn lại được xử lý bởi anyRequest().authenticated(). Điều này có nghĩa là chỉ cần người dùng đăng nhập thành công thì sẽ được phép truy cập mọi đường dẫn chưa được cấu hình riêng.

Đường dẫn /admin/orders không có bất kỳ quy tắc nào yêu cầu người dùng phải có vai trò ADMIN. Vì vậy, khi tài khoản user đăng nhập thành công, Spring Security chỉ xác nhận rằng người dùng đã được xác thực và cho phép truy cập vào đường dẫn này.

Nguyên nhân gốc rễ của vấn đề là cấu hình bảo mật hiện tại chưa bổ sung quy tắc phân quyền dựa trên vai trò cho nhóm đường dẫn /admin/**. Do đó, hệ thống chưa thể phân biệt được người dùng thông thường và quản trị viên khi truy cập các chức năng quản trị.

Phần 2: Thực thi
@Configuration
public class SecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {

        http
                .authorizeHttpRequests(authorize -> authorize

                        // Trang công khai
                        .requestMatchers("/", "/public/**").permitAll()

                        // Chỉ ADMIN được truy cập
                        .requestMatchers("/admin/**").hasRole("ADMIN")

                        // Các request còn lại phải đăng nhập
                        .anyRequest().authenticated()
                )
                .formLogin(form -> form.permitAll())
                .logout(logout -> logout.permitAll());

        return http.build();
    }

    @Bean
    public UserDetailsService userDetailsService() {

        UserDetails user = User.builder()
                .username("user")
                .password(passwordEncoder().encode("password"))
                .roles("USER")
                .build();

        UserDetails admin = User.builder()
                .username("admin")
                .password(passwordEncoder().encode("password"))
                .roles("ADMIN")
                .build();

        return new InMemoryUserDetailsManager(user, admin);
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}