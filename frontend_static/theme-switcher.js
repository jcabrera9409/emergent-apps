/**
 * Theme Switcher Utility
 * 
 * Este archivo demuestra cómo usar las variables CSS para cambiar temas.
 * Puede ser integrado en script.js para funcionalidad completa de temas.
 */

// Temas disponibles
const THEMES = {
    default: 'indigo',
    blue: 'blue',
    emerald: 'emerald', 
    purple: 'purple',
    dark: 'dark'
};

// Función para cambiar tema
function setTheme(theme) {
    const root = document.documentElement;
    
    // Remover tema anterior
    Object.values(THEMES).forEach(t => {
        root.removeAttribute(`data-theme`);
    });
    
    // Aplicar nuevo tema
    if (theme !== 'default') {
        root.setAttribute('data-theme', theme);
    }
    
    // Guardar preferencia
    localStorage.setItem('preferred-theme', theme);
    
    // Agregar clase de transición suave
    document.body.classList.add('theme-transition');
    
    // Remover clase después de la transición
    setTimeout(() => {
        document.body.classList.remove('theme-transition');
    }, 300);
}

// Función para obtener tema guardado
function getSavedTheme() {
    return localStorage.getItem('preferred-theme') || 'default';
}

// Función para detectar preferencia del sistema
function getSystemTheme() {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'default';
}

// Inicializar tema al cargar página
function initializeTheme() {
    const savedTheme = getSavedTheme();
    const systemTheme = getSystemTheme();
    
    // Usar tema guardado o tema del sistema
    setTheme(savedTheme !== 'default' ? savedTheme : systemTheme);
}

// Escuchar cambios en preferencias del sistema
window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', (e) => {
    if (getSavedTheme() === 'default') {
        setTheme(e.matches ? 'dark' : 'default');
    }
});

// Ejemplo de uso:
// setTheme('blue');
// setTheme('dark');
// setTheme('emerald');

// Auto-inicializar si este script se carga
if (typeof document !== 'undefined') {
    document.addEventListener('DOMContentLoaded', initializeTheme);
}

// Exportar funciones para uso en otros archivos
if (typeof window !== 'undefined') {
    window.ThemeSwitcher = {
        setTheme,
        getSavedTheme,
        getSystemTheme,
        THEMES
    };
}
