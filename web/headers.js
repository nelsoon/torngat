// The response headers the built interface is served with. The browser tests serve the build with
// them (scripts/serve.js); the program that serves it on a node must send the same.

// React Aria adds one <style> to <head> the first time something can be pressed (`touch-action` for
// pressable elements). The policy allows that exact text by its hash, not inline styles. A new
// React Aria that changes the text fails the browser test.
const reactAriaPressableStyle = "'sha256-38RhXrc7EdReTKsOm23ZPOCUgniTUUcjky8QOOrQx6o='"

export const contentSecurityPolicy = [
  "default-src 'none'",
  "script-src 'self'",
  `style-src 'self' ${reactAriaPressableStyle}`,
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "require-trusted-types-for 'script'",
  // No code, a dependency's neither, may make a Trusted Types policy to get around the line above.
  "trusted-types 'none'",
].join('; ')

export const securityHeaders = {
  'Content-Security-Policy': contentSecurityPolicy,
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
}
