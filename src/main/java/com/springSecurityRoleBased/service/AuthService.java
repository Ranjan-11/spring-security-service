package com.springSecurityRoleBased.service;

import com.springSecurityRoleBased.dto.UserRoleDto;
import com.springSecurityRoleBased.entity.UserRole;
import com.springSecurityRoleBased.repository.UserRoleRepository;
import com.springSecurityRoleBased.response.ApiResponse;
import org.springframework.beans.BeanUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class AuthService {
    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private UserRoleRepository userRoleRepository;

    public ApiResponse<String> signUp(UserRoleDto dto) {
    ApiResponse<String> response = new ApiResponse<>();
    if (userRoleRepository.existsUserByUsername(dto.getUsername())){
        response.setMessage("Registration Failed");
        response.setData("User With Username Already Exists");
        response.setStatus(500);
        return response;
    }
    if (userRoleRepository.existsUserByEmail(dto.getEmail())){
            response.setMessage("Registration Failed");
            response.setData("User With Email Already Exists");
            response.setStatus(500);
            return response;
    }

        UserRole user = new UserRole();
        BeanUtils.copyProperties(dto,user);
        user.setRole("ROLE_ADMIN");
        user.setPassword(passwordEncoder.encode(dto.getPassword()));

        userRoleRepository.save(user);
        response.setMessage("Registration Successful");
        response.setData("User data Saved");
        response.setStatus(201);
        return response;

    }
}
