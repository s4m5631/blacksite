/** Palette from the brief: near-black/charcoal surfaces, restrained military green, amber, red. */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: "#0a0c0a", panel: "#111411", raised: "#171b17", line: "#252b25",
        mute: "#7b857b", text: "#c9d1c9", mil: "#6b8f4e", milbright: "#8fb56a",
        amber: "#d9a441", crit: "#d1493f",
      },
      fontFamily: { mono: ['"JetBrains Mono"', "ui-monospace", "monospace"] },
    },
  },
  plugins: [],
};
