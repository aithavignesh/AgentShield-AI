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
        navy: "#10172A",
        midnight: "#10172A",
        graphite: "#182238",
        electric: "#356DF3",
        cyanaccent: "#17C8D4",
        violetaccent: "#7957E8",
        tealaccent: "#14B8A6",
        primary: "#356DF3",
        success: "#16A34A",
        warning: "#D97706",
        danger: "#DC2626",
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
