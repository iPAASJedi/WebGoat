# Security fix: Change this code to not perform redirects based on user-controlled data.

|          Item           |                                         Detail                                          |
|-------------------------|-----------------------------------------------------------------------------------------|
| Finding                 | `S5146-AZacUIWf` (SonarQube issue `AZacUIWf8LuA_9mU5Mt4`)                               |
| Rule                    | `javasecurity:S5146` · CWE-601 · severity **critical**                                  |
| Location                | `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21` |
| First reported          | 2025-10-06T13:57:15+0000                                                                |
| Scanner effort estimate | 30 min                                                                                  |
| Fixed with              | AST pattern `java-open-redirect` (deterministic syntax-tree rewrite)                    |

## What was wrong

/OpenRedirect/realRedirect built "redirect:" + the user-supplied url parameter with no validation. An attacker could craft a link on this site that sends victims to an arbitrary external site (phishing, token leakage). CWE-601, Sonar S5146.

### How untrusted data reaches the code (taint flow from the scanner)

1. `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:19` - Source: a user can craft an HTTP request with malicious content
2. `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:19` - This instruction can propagate malicious content
3. `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21` - The malicious content is concatenated into the string
4. `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21` - This concatenation can propagate malicious content to the newly created string
5. `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21` - Sink: this invocation is not safe; a malicious value can be used as argument

## What changed

The controller now only redirects to same-site relative paths. A target must start with a single "/", must not start with "//", must contain no backslashes or control characters, and must parse as a URI with no scheme or authority. Anything else redirects to "/".

### Why this fix

It is a small change inside the controller and needs no configuration. A relative-path check is stricter than a host deny-list. An allow-list of hosts was rejected because the endpoint has no legitimate external targets.

### Code change

<!-- agentswarmguard:diff:start -->
```diff
diff --git a/src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java b/src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java
index 0de377d..3023c1d 100644
--- a/src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java
+++ b/src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java
@@ -4,6 +4,8 @@
  */
 package org.owasp.webgoat.lessons.openredirect;
 
+import java.net.URI;
+import java.net.URISyntaxException;
 import org.springframework.stereotype.Controller;
 import org.springframework.web.bind.annotation.GetMapping;
 import org.springframework.web.bind.annotation.RequestParam;
@@ -14,10 +16,38 @@ import org.springframework.web.servlet.ModelAndView;
  */
 @Controller
 public class OpenRedirectRealRedirect {
+  private static final String SAFE_REDIRECT_FALLBACK = "/";
 
   @GetMapping("/OpenRedirect/realRedirect")
   public ModelAndView real(@RequestParam("url") String url) {
-    // Intentionally vulnerable: no validation
-    return new ModelAndView("redirect:" + url);
+    // Only same-site relative paths may be redirected to (Sonar S5146, CWE-601)
+    return new ModelAndView("redirect:" + safeRedirectTarget(url));
+  }
+
+  /**
+   * Returns the target only if it is a same-site relative path, otherwise a safe default.
+   *
+   * <p>Rejects absolute URLs, protocol-relative URLs, backslashes and control characters, so a
+   * user-supplied value cannot send the browser to another site (Sonar S5146, CWE-601).
+   */
+  private static String safeRedirectTarget(String target) {
+    if (target == null || !target.startsWith("/") || target.startsWith("//")) {
+      return SAFE_REDIRECT_FALLBACK;
+    }
+    for (int i = 0; i < target.length(); i++) {
+      char c = target.charAt(i);
+      if (c == '\\' || Character.isISOControl(c)) {
+        return SAFE_REDIRECT_FALLBACK;
+      }
+    }
+    try {
+      URI uri = new URI(target);
+      if (uri.isAbsolute() || uri.getRawAuthority() != null) {
+        return SAFE_REDIRECT_FALLBACK;
+      }
+    } catch (URISyntaxException e) {
+      return SAFE_REDIRECT_FALLBACK;
+    }
+    return target;
   }
 }
```
<!-- agentswarmguard:diff:end -->

## Tests

OpenRedirectRealRedirectS5146Test checks that absolute URLs, protocol-relative URLs, backslash tricks and javascript: URLs fall back to "redirect:/". It also checks that a same-site relative path is kept. The external-URL cases fail on the old code.

New delta test files (they cover only the changed behaviour):

- `src/test/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirectS5146Test.java`

### Existing tests changed

- `src/test/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectLessonMetadataTest.java`

OpenRedirectLessonMetadataTest.realRedirectReturnsRedirectPrefixForSuppliedUrl asserted that https://attacker.example was redirected to as-is, which is the vulnerable behavior. It now uses the relative path /welcome and expects redirect:/welcome. Its purpose of checking the redirect prefix is unchanged.

## Residual risk and follow-ups

The WebGoat lesson page OpenRedirect.html may link to this endpoint with an external URL as a demonstration. That demo will now land on "/" instead. Other lesson endpoints were not reviewed. Relative paths are not checked against an allow-list of in-app routes.

## Reviewer checklist

- [ ] The change is limited to the reported issue and keeps intended behaviour elsewhere.
- [ ] The delta tests fail on the old code and pass on the new code.
- [ ] Any change to an existing test reflects the intended secure behaviour.
- [ ] The scanner no longer reports this issue after re-analysis of this branch.

_Generated by AgentSwarmGuard. A person must review and merge this change._
