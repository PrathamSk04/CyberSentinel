import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        navy: {
          950: "#050B18",
          900: "#071024",
          800: "#0C1832",
          700: "#122346",
          600: "#1A315E",
        },
        cyber: {
          cyan: "#22D3EE",
          blue: "#3B82F6",
          glow: "#06B6D4",
        },
        risk: {
          safe: "#10B981",
          suspicious: "#F59E0B",
          scam: "#EF4444",
        },
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "monospace"],
      },
    },
  },
  plugins: [],
};

export default config;
