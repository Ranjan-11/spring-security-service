package com.springSecurityRoleBased.repository;

import com.springSecurityRoleBased.entity.UserRole;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserRoleRepository extends JpaRepository<UserRole, Long> {
    UserRole findUserByUsername(String username);
    UserRole findUserByEmail(String email);

    boolean existsUserByUsername(String username);
    boolean existsUserByEmail(String email);
}