import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// base: "./" makes the built app work from any folder or sub-path
// (GitHub Pages, a shared drive, or a plain double-clicked index.html).

/**
 * Adds a Content-Security-Policy to the *built* index.html only.
 *
 * The app loads no scripts, styles, fonts or images from anywhere else, and it
 * makes no network requests at all, so the policy can be very strict:
 *   default-src 'self'      everything must come from this site
 *   script-src 'self'       no inline <script>, no third-party scripts
 *   style-src 'self' 'unsafe-inline'   React writes style="" attributes
 *   img-src 'self' data:    icons and inline SVG only
 *   connect-src 'self' https://api.emailjs.com https://openrouter.ai https://api.open-meteo.com https://geocoding-api.open-meteo.com https://en.wikipedia.org   only EmailJS may be called (to send a code)
 *   object-src 'none', base-uri 'none', form-action 'none'
 *
 * It is not added in `npm run dev`, because Vite's dev server needs inline
 * scripts and a websocket for hot reload.
 */
function contentSecurityPolicy() {
  const policy = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self' https://api.emailjs.com",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join("; ");

  return {
    name: "cybersentinel-csp",
    apply: "build",
    transformIndexHtml(html) {
      return html.replace(
        "</head>",
        `  <meta http-equiv="Content-Security-Policy" content="${policy}" />\n  </head>`,
      );
    },
  };
}

export default defineConfig({
  plugins: [react(), contentSecurityPolicy()],
  base: "./",
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
});
