/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        graybg: "#080B12",
        surface: "#0F1420",
        surfaceHover: "#151C2C",
        primary: "#7C3AED",
        secondary: "#06B6D4",
        accent: "#00E599",
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "monospace"],
      },
    },
  },
  plugins: [],
};
