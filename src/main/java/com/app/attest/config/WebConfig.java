package com.app.attest.config;

import com.app.attest.interceptor.AssertionInterceptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Web MVC configuration — registers the assertion interceptor for all /api/** paths.
 */
@Configuration
public class WebConfig implements WebMvcConfigurer {

    @Autowired
    private AssertionInterceptor assertionInterceptor;

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(assertionInterceptor)
                .addPathPatterns("/api/**");
    }
}
