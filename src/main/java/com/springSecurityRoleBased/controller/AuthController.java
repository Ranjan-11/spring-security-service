package com.springSecurityRoleBased.controller;

import com.springSecurityRoleBased.dto.LoginDto;
import com.springSecurityRoleBased.dto.UserRoleDto;
import com.springSecurityRoleBased.entity.UserRole;
import com.springSecurityRoleBased.repository.UserRoleRepository;
import com.springSecurityRoleBased.response.ApiResponse;
import com.springSecurityRoleBased.service.AuthService;
import com.springSecurityRoleBased.service.JWTService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/roleBased/auth")
public class AuthController {
    @Autowired
    private JWTService jwtService;

    @Autowired
    private AuthService authService;

    @Autowired
    private AuthenticationManager authenticationManager;

    @Autowired
    private UserRoleRepository userRoleRepository;
    // /api/roleBased/auth/SignUp


    @PostMapping("/SignUp")
    public ResponseEntity<ApiResponse<String>> doSignUp(@RequestBody UserRoleDto dto){
        ApiResponse<String> response = authService.signUp(dto);
        return new ResponseEntity<>(response, HttpStatusCode.valueOf(response.getStatus()));
    }


//  /api/roleBased/auth/login
    @PostMapping("/login")
    public ResponseEntity<ApiResponse<String>> doLogin(@RequestBody LoginDto loginDto){
        UsernamePasswordAuthenticationToken token = new UsernamePasswordAuthenticationToken(
                loginDto.getUsername(),loginDto.getPassword()
        );

        ApiResponse<String> response = new ApiResponse<>();
        try{
            Authentication authenticate = authenticationManager.authenticate(token);
            if (authenticate.isAuthenticated()){
                String jwtToken = jwtService.generateToken(loginDto.getUsername(),
                        authenticate.getAuthorities().iterator().next().getAuthority());
                response.setMessage("Logging Successful");
                response.setData(jwtToken);
                response.setStatus(200);
                return new ResponseEntity<>(response, HttpStatus.OK);
            }
        }catch (Exception e){
            e.printStackTrace();
        }
        response.setMessage("Logging Failed");
        response.setData("User Un Authorized Access");
        response.setStatus(401);
        return new ResponseEntity<>(response,HttpStatus.UNAUTHORIZED);
    }

    // /api/roleBased/auth/welcome
    @GetMapping("/welcome")
    public String hello(){
        return "Hello Guys";
    }

    // /api/roleBased/auth/profile
    @GetMapping("/profile")
    public ResponseEntity<String> loggedProfile(
            @AuthenticationPrincipal UserDetails userDetails) {

        return new ResponseEntity<>(userDetails.getUsername(),HttpStatus.OK);

    }

    // /api/roleBased/auth/roleMsg
    @GetMapping("/roleMsg")
    public String getMsg(){
        return "This msg is Give The Role Based Login Accessed";
    }



    @GetMapping("/get-user")
    public UserRole getUserByUsername(@RequestParam("username") String username){
        return userRoleRepository.findUserByUsername(username);
    }


}
