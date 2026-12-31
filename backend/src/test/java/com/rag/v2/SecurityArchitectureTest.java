package com.rag.v2;

import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaMethodCall;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchCondition;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.lang.ConditionEvents;
import com.tngtech.archunit.lang.SimpleConditionEvent;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Controller;
import org.springframework.stereotype.Repository;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.filter.OncePerRequestFilter;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noFields;

@AnalyzeClasses(
        packages = "com.rag.v2",
        importOptions = ImportOption.DoNotIncludeTests.class
)
class SecurityArchitectureTest {

    @ArchTest
    static final ArchRule controllers_must_not_call_jdbc_template_directly =
            noClasses()
                    .that().areAnnotatedWith(RestController.class)
                    .or().areAnnotatedWith(Controller.class)
                    .should().dependOnClassesThat().areAssignableTo(JdbcTemplate.class)
                    .orShould().dependOnClassesThat().areAssignableTo(NamedParameterJdbcTemplate.class)
                    .because("Controllers must never access JdbcTemplate directly; go through services using RlsTransactionTemplate.");

    @ArchTest
    static final ArchRule controllers_must_not_depend_on_repositories_directly =
            noClasses()
                    .that().areAnnotatedWith(RestController.class)
                    .or().areAnnotatedWith(Controller.class)
                    .should().dependOnClassesThat().areAnnotatedWith(Repository.class)
                    .orShould().dependOnClassesThat().resideInAPackage("..repository..")
                    .allowEmptyShould(true)
                    .because("Controllers must not call repositories directly and bypass RLS context enforcement.");

    @ArchTest
    static final ArchRule only_rls_and_tenant_lookup_may_inject_jdbc_template =
            noFields()
                    .that().areDeclaredInClassesThat().resideOutsideOfPackage("com.rag.v2.rls..")
                    .and().areDeclaredInClassesThat().doNotHaveFullyQualifiedName("com.rag.v2.auth.AuthService")
                    .and().areDeclaredInClassesThat().doNotHaveFullyQualifiedName("com.rag.v2.outbox.OutboxSyncWorker")
                    .should().haveRawType(JdbcTemplate.class)
                    .orShould().haveRawType(NamedParameterJdbcTemplate.class)
                    .because("Database queries must run through RlsTransactionTemplate so PostgreSQL RLS session variables are always set. Only AuthService (pre-auth lookup) and OutboxSyncWorker (per-tenant RLS outbox polling) are exempted.");

    @ArchTest
    static final ArchRule outbound_http_clients_must_not_bypass_hmac_signer =
            noClasses()
                    .that().resideOutsideOfPackage("com.rag.v2.security..")
                    .should().dependOnClassesThat().areAssignableTo(RestTemplate.class)
                    .orShould().dependOnClassesThat().areAssignableTo(RestClient.class)
                    .orShould().dependOnClassesThat().haveFullyQualifiedName("org.springframework.web.reactive.function.client.WebClient")
                    .because("All outbound calls to the FastAPI AI service must go through HmacRequestSigner.");

    @ArchTest
    static final ArchRule security_filters_must_fail_closed =
            classes()
                    .that().resideInAPackage("com.rag.v2.security..")
                    .and().areAssignableTo(OncePerRequestFilter.class)
                    .should(failClosedFilterCondition())
                    .because("Security filters must reject unauthorized requests via sendError and clear SecurityContextHolder on failure.");

    private static ArchCondition<JavaClass> failClosedFilterCondition() {
        return new ArchCondition<>("clear SecurityContextHolder and call HttpServletResponse.sendError on failure") {
            @Override
            public void check(JavaClass item, ConditionEvents events) {
                boolean callsSendError = false;
                boolean callsClearContext = false;

                for (JavaMethodCall call : item.getMethodCallsFromSelf()) {
                    String owner = call.getTargetOwner().getName();
                    String name = call.getName();
                    if (owner.equals(HttpServletResponse.class.getName()) && name.equals("sendError")) {
                        callsSendError = true;
                    }
                    if (owner.equals(SecurityContextHolder.class.getName()) && name.equals("clearContext")) {
                        callsClearContext = true;
                    }
                }

                if (!callsSendError) {
                    events.add(SimpleConditionEvent.violated(
                            item,
                            item.getName() + " does not call HttpServletResponse.sendError(...) to fail closed"
                    ));
                }
                if (!callsClearContext) {
                    events.add(SimpleConditionEvent.violated(
                            item,
                            item.getName() + " does not call SecurityContextHolder.clearContext() on failure"
                    ));
                }
            }
        };
    }
}
