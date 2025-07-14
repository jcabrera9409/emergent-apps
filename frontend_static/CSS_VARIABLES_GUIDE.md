# Sistema de Variables CSS y Temas

## 📋 Descripción General

Se ha implementado un sistema robusto de variables CSS (Custom Properties) que abstrae todos los colores, espaciados, transiciones y otros valores del diseño en parámetros reutilizables y fácilmente personalizables.

## 🎨 Variables de Color

### Colores Primarios
```css
--color-primary-50: #eef2ff    /* Muy claro */
--color-primary-100: #e0e7ff   /* Claro */
--color-primary-500: #4f46e5   /* Base (Indigo) */
--color-primary-600: #4338ca   /* Oscuro */
--color-primary-700: #3730a3   /* Muy oscuro */
```

### Colores de Estado
- **Success**: `--color-success-*` (Verde)
- **Error**: `--color-error-*` (Rojo)
- **Warning**: `--color-warning-*` (Amarillo)
- **Info**: `--color-info-*` (Azul)

### Colores Neutros
- **Grises**: `--color-gray-50` a `--color-gray-900`
- **Blanco**: `--color-white`

## 📏 Variables de Espaciado

```css
--space-1: 0.25rem    /* 4px */
--space-2: 0.5rem     /* 8px */
--space-3: 0.75rem    /* 12px */
--space-4: 1rem       /* 16px */
--space-6: 1.5rem     /* 24px */
```

## 🔄 Variables de Transición

```css
--transition-fast: 0.2s ease      /* Rápida */
--transition-normal: 0.3s ease    /* Normal */
--transition-slow: 0.5s ease      /* Lenta */
```

## 📐 Variables de Radio de Borde

```css
--radius-sm: 0.25rem    /* Pequeño */
--radius-md: 0.375rem   /* Mediano */
--radius-lg: 0.5rem     /* Grande */
--radius-xl: 10px       /* Extra grande */
```

## 🌓 Sistema de Temas

### Temas Disponibles

1. **Default (Indigo)**: Tema por defecto
2. **Blue**: Azul profesional
3. **Emerald**: Verde esmeralda
4. **Purple**: Púrpura vibrante
5. **Dark**: Modo oscuro

### Cambio de Temas

```javascript
// Cambiar a tema azul
ThemeSwitcher.setTheme('blue');

// Cambiar a modo oscuro
ThemeSwitcher.setTheme('dark');

// Volver al tema por defecto
ThemeSwitcher.setTheme('default');
```

### Implementación Automática

```html
<!-- Incluir en index.html antes del cierre de </body> -->
<script src="theme-switcher.js"></script>
```

## 🎯 Clases de Utilidad

### Backgrounds
```css
.bg-primary        /* Fondo primario */
.bg-primary-light  /* Fondo primario claro */
.bg-success        /* Fondo de éxito */
.bg-error          /* Fondo de error */
.bg-warning        /* Fondo de advertencia */
```

### Textos
```css
.text-primary      /* Texto primario */
.text-success      /* Texto de éxito */
.text-error        /* Texto de error */
.text-warning      /* Texto de advertencia */
.text-muted        /* Texto silenciado */
```

### Bordes
```css
.border-primary    /* Borde primario */
.border-success    /* Borde de éxito */
.border-error      /* Borde de error */
.border-light      /* Borde claro */
```

### Botones
```css
.btn-primary       /* Botón primario */
.btn-secondary     /* Botón secundario */
```

## 📱 Modo Oscuro Automático

El sistema detecta automáticamente la preferencia del usuario:

```css
@media (prefers-color-scheme: dark) {
    /* Estilos automáticos para modo oscuro */
}
```

## 🔧 Personalización

### Crear un Nuevo Tema

```css
[data-theme="mi-tema"] {
    --color-primary-500: #ff6b6b;  /* Rojo coral */
    --color-primary-600: #ff5252;
    --color-primary-700: #d32f2f;
}
```

### Uso en JavaScript

```javascript
// Aplicar tema personalizado
document.documentElement.setAttribute('data-theme', 'mi-tema');
```

## ✅ Beneficios

1. **Mantenibilidad**: Cambio de colores desde un solo lugar
2. **Consistencia**: Variables garantizan uniformidad
3. **Temas Dinámicos**: Cambio de apariencia sin recargar
4. **Accesibilidad**: Soporte nativo para preferencias del usuario
5. **Performance**: Sin JavaScript adicional para estilos base
6. **Escalabilidad**: Fácil adición de nuevos temas

## 🚀 Migración del Código Existente

### Antes
```css
color: #4f46e5;
background-color: #10b981;
padding: 0.5rem 1rem;
```

### Después
```css
color: var(--color-primary-500);
background-color: var(--color-success-500);
padding: var(--space-2) var(--space-4);
```

## 📈 Próximos Pasos

1. Integrar `theme-switcher.js` en `script.js`
2. Añadir selector de temas en el dashboard
3. Crear más variantes de color
4. Implementar temas por namespace
5. Añadir animaciones de transición entre temas

---

**Nota**: Todas las mejoras mantienen la compatibilidad total con el diseño y funcionalidad existentes.
