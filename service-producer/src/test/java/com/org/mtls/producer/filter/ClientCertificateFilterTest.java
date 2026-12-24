package com.org.mtls.producer.filter;

import static org.assertj.core.api.Assertions.assertThat;

import com.org.mtls.producer.config.MtlsProperties;
import java.util.Set;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

/** Which requests skip the CN check. None of them carries a certificate, so a checked request gets 403. */
class ClientCertificateFilterTest {

    private final ClientCertificateFilter filter =
            new ClientCertificateFilter(new MtlsProperties(Set.of("service-consumer"), true));

    @ParameterizedTest(name = "{0} -> {2}")
    @CsvSource({
        // raw request URI                              , path Tomcat resolves it to  , expected status
        "/actuator/health                               , /actuator/health            , 200",
        "/actuator/health/liveness                      , /actuator/health/liveness   , 200",
        "/actuator/info                                 , /actuator/info              , 403",
        "/actuator/healthy                              , /actuator/healthy           , 403",
        "/actuator/health/../../api/v1/greetings/mtls   , /api/v1/greetings/mtls      , 403",
        "/api/v1/greetings/mtls                         , /api/v1/greetings/mtls      , 403",
    })
    void onlyHealthSkipsTheCnCheck(String requestUri, String servletPath, int expectedStatus) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", requestUri);
        request.setServletPath(servletPath);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(expectedStatus);
    }
}
