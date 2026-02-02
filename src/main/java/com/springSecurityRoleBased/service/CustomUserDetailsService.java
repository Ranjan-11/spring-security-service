package com.springSecurityRoleBased.service;

import com.springSecurityRoleBased.entity.UserRole;
import com.springSecurityRoleBased.repository.UserRoleRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.Collections;

@Service
public class CustomUserDetailsService implements UserDetailsService {
    @Autowired
    private UserRoleRepository userRoleRepository;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        UserRole userInfo = userRoleRepository.findUserByUsername(username);

        return new org.springframework.security.core.userdetails.User(
                userInfo.getUsername(),userInfo.getPassword(), Collections.singleton(
                        new SimpleGrantedAuthority(userInfo.getRole()))
        );
    }
}
