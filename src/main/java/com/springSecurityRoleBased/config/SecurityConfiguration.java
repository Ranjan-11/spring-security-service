package com.springSecurityRoleBased.config;

import com.springSecurityRoleBased.service.CustomUserDetailsService;
import com.springSecurityRoleBased.service.JWTFilter;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.stereotype.Service;

@Configuration
@EnableWebSecurity
public class SecurityConfiguration {

    @Autowired
    private JWTFilter jwtFilter;

    @Bean
    public PasswordEncoder getEncode(){

        return new BCryptPasswordEncoder();
    }

    @Bean
    public AuthenticationManager manager(AuthenticationConfiguration configuration) throws Exception{
        return configuration.getAuthenticationManager();
    }

    @Bean
    public AuthenticationProvider authenticationProvider(CustomUserDetailsService service ,PasswordEncoder passwordEncoder)
    {
        DaoAuthenticationProvider daoProvider = new DaoAuthenticationProvider();
        daoProvider.setUserDetailsService(service);
        daoProvider.setPasswordEncoder(passwordEncoder);
        return daoProvider;
    }

    String[] PublicEndpoint = {
            "/api/roleBased/auth/SignUp",
            "/api/roleBased/auth/login",
            "/api/roleBased/auth/profile",
            "/api/roleBased/auth/welcome"
    };

    @Bean
    public SecurityFilterChain appConfig(HttpSecurity http) throws Exception{
        http.csrf(csrf-> csrf.disable())
                .authorizeHttpRequests(
                        req-> {
                            req
                                    .requestMatchers(PublicEndpoint)
                                    .permitAll()
                                    .requestMatchers("/api/roleBased/auth/roleMsg",
                                            "/message")
                                    .hasRole("ADMIN")
                                    .anyRequest().authenticated();
                        }
                ).addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }
}
