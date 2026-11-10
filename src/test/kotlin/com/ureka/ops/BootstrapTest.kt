package com.ureka.ops

import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.test.context.ActiveProfiles
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.*

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class BootstrapTest {
    @Autowired lateinit var mvc: MockMvc
    @Test
    fun exposesBootstrapAndProbeEndpoints() {
        mvc.perform(get("/internal/bootstrap")).andExpect(status().isOk)
            .andExpect(jsonPath("$.service").value("ureka-ops"))
        for (path in listOf("/healthz", "/readyz")) {
            mvc.perform(get(path)).andExpect(status().isOk)
                .andExpect(jsonPath("$.status").value("UP"))
        }
    }
}
