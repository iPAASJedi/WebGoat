/*
 * SPDX-FileCopyrightText: Copyright © 2025 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.openredirect;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** Delta tests for the open redirect fix (Sonar S5146) in {@link OpenRedirectRealRedirect#real}. */
class OpenRedirectRealRedirectS5146Test {

  private final OpenRedirectRealRedirect controller = new OpenRedirectRealRedirect();

  @Test
  void externalAbsoluteUrlFallsBackToSafeDefault() {
    assertThat(redirectFor("https://attacker.example")).isEqualTo("redirect:/");
  }

  @Test
  void protocolRelativeUrlFallsBackToSafeDefault() {
    assertThat(redirectFor("//attacker.example")).isEqualTo("redirect:/");
  }

  @Test
  void backslashTrickFallsBackToSafeDefault() {
    assertThat(redirectFor("/\\attacker.example")).isEqualTo("redirect:/");
  }

  @Test
  void javascriptSchemeFallsBackToSafeDefault() {
    assertThat(redirectFor("javascript:alert(1)")).isEqualTo("redirect:/");
  }

  @Test
  void sameSiteRelativePathIsKept() {
    assertThat(redirectFor("/dashboard?tab=2")).isEqualTo("redirect:/dashboard?tab=2");
  }

  private String redirectFor(String target) {
    return controller.real(target).getViewName();
  }
}
