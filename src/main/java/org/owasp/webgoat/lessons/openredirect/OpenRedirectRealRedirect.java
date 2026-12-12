/*
 * SPDX-FileCopyrightText: Copyright © 2025 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.openredirect;

import java.net.URI;
import java.net.URISyntaxException;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;

/**
 * Provides a real 302 redirect for experimentation separate from assignment scoring.
 */
@Controller
public class OpenRedirectRealRedirect {
  private static final String SAFE_REDIRECT_FALLBACK = "/";

  @GetMapping("/OpenRedirect/realRedirect")
  public ModelAndView real(@RequestParam("url") String url) {
    // Only same-site relative paths may be redirected to (Sonar S5146, CWE-601)
    return new ModelAndView("redirect:" + safeRedirectTarget(url));
  }

  /**
   * Returns the target only if it is a same-site relative path, otherwise a safe default.
   *
   * <p>Rejects absolute URLs, protocol-relative URLs, backslashes and control characters, so a
   * user-supplied value cannot send the browser to another site (Sonar S5146, CWE-601).
   */
  private static String safeRedirectTarget(String target) {
    if (target == null || !target.startsWith("/") || target.startsWith("//")) {
      return SAFE_REDIRECT_FALLBACK;
    }
    for (int i = 0; i < target.length(); i++) {
      char c = target.charAt(i);
      if (c == '\\' || Character.isISOControl(c)) {
        return SAFE_REDIRECT_FALLBACK;
      }
    }
    try {
      URI uri = new URI(target);
      if (uri.isAbsolute() || uri.getRawAuthority() != null) {
        return SAFE_REDIRECT_FALLBACK;
      }
    } catch (URISyntaxException e) {
      return SAFE_REDIRECT_FALLBACK;
    }
    return target;
  }
}
