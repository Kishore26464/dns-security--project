/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        soc: {
          bg: '#0B1120',
          sidebar: '#111827',
          card: '#182235',
          cardHover: '#1F2C43',
          border: '#26334D',
          cyan: '#06B6D4',
          blue: '#3B82F6',
          purple: '#8B5CF6',
          success: '#10B981',
          warning: '#F59E0B',
          critical: '#EF4444',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
    },
  },
  plugins: [],
};
