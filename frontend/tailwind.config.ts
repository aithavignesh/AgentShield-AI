import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: ["class"],
  content: [
    "./app/**/*.{js,ts,jsx,tsx,mdx}",
    "./components/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        brand: "#C62828",
        "brand-deep": "#991B1B",
        "brand-accent": "#EF4444",
        ink: "#17233B",
        primary: "#C62828",
        success: "#15803D",
        warning: "#D97706",
        danger: "#C62828",
        canvas: "var(--bg-canvas)",
        surface: "var(--bg-surface)",
        "surface-subtle": "var(--bg-surface-subtle)",
        "surface-hover": "var(--bg-surface-hover)",
        border: "var(--border-default)",
        "border-strong": "var(--border-strong)",
        foreground: "var(--text-primary)",
        muted: "var(--text-secondary)",
        subtle: "var(--text-muted)",
      },
    },
  },
  plugins: [],
};

export default config;
