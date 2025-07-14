# Frontend Estático - Gestor de Credenciales

Este es el frontend estático del gestor de credenciales, desarrollado en HTML, CSS y JavaScript vanilla. Incluye toda la funcionalidad de navegación y UI sin conexión al backend.

## Características

### 🔐 Autenticación
- Formulario de login/registro con validación
- Intercambio entre modos de login y registro
- Credenciales demo: `admin / admin`

### 📊 Dashboard
- Estadísticas de namespaces y credenciales
- Diseño tipo admin profesional
- Navegación por pestañas

### 🏷️ Gestión de Namespaces
- Crear, ver y eliminar namespaces
- Tarjetas interactivas con hover effects
- Contadores de credenciales por namespace

### 🔑 Gestión de Credenciales
- Soporte para 4 tipos de credenciales:
  - Usuario/Contraseña
  - API Keys
  - Tokens
  - Archivos de configuración
- Vista detallada con función copiar al portapapeles
- Modales para crear y ver credenciales

### 🎨 Diseño
- Interfaz moderna con Tailwind CSS
- Animaciones y transiciones suaves
- Diseño responsivo
- Notificaciones toast
- Iconos SVG integrados

## Estructura de Archivos

```
frontend_static/
├── index.html          # Página principal con todas las vistas
├── styles.css          # Estilos personalizados y animaciones
├── script.js           # Lógica de JavaScript y datos mock
└── README.md          # Esta documentación
```

## Datos Mock

El archivo `script.js` incluye datos de ejemplo para demostrar la funcionalidad:

- **Usuario demo**: admin/admin
- **3 Namespaces**: Desarrollo, Producción, APIs Externas
- **12 Credenciales** distribuidas entre los namespaces
- **Diferentes tipos** de credenciales para mostrar la versatilidad

## Funcionalidades Implementadas

### Navegación
- Login/Logout funcional
- Navegación entre pestañas
- Rutas simuladas sin recarga de página

### Interacciones
- Crear/eliminar namespaces
- Crear/eliminar credenciales
- Ver detalles de credenciales
- Copiar credenciales al portapapeles
- Cambio dinámico de formularios según tipo

### Validaciones
- Validación de campos requeridos
- Confirmaciones de eliminación
- Mensajes de error y éxito

### Animaciones
- Transiciones suaves entre vistas
- Efectos hover en tarjetas
- Animaciones de carga
- Notificaciones animadas

## Personalización

### Colores
Puedes cambiar el esquema de colores editando las clases de Tailwind CSS:
- `bg-indigo-600` para botones primarios
- `text-indigo-600` para enlaces
- `border-indigo-500` para elementos activos

### Tipos de Credenciales
Para agregar nuevos tipos, modifica:
1. El select en el modal de credenciales
2. Las funciones `updateCredentialFields()` y `createCredentialCard()`
3. El objeto `typeLabels` en `script.js`

### Datos Mock
Los datos de ejemplo se encuentran en el objeto `mockData` en `script.js`. Puedes modificar:
- Usuarios de prueba
- Namespaces iniciales
- Credenciales de ejemplo

## Uso con Spring Boot + Angular

Este frontend estático te sirve como referencia para implementar en Angular:

1. **Componentes**: Cada modal y vista puede ser un componente Angular
2. **Servicios**: La lógica de mock puede convertirse en servicios HTTP
3. **Modelos**: Los objetos JavaScript pueden ser interfaces TypeScript
4. **Estilos**: Los estilos CSS pueden integrarse con Angular Material

## Navegación

1. **Página de Login**: Usa `admin/admin` para acceder
2. **Dashboard**: Vista principal con estadísticas
3. **Pestaña Namespaces**: Gestión de namespaces
4. **Pestaña Credenciales**: Gestión de credenciales (requiere seleccionar namespace)

## Características Técnicas

- **Vanilla JavaScript**: Sin frameworks, fácil de entender
- **Responsive Design**: Funciona en móviles y desktop
- **Accessibility**: Elementos semánticos y navegación por teclado
- **Performance**: Carga rápida y animaciones optimizadas
- **Cross-browser**: Compatible con navegadores modernos

## Próximos Pasos

Para integrar con Spring Boot + Angular:

1. Convertir los componentes HTML a Angular Components
2. Implementar servicios HTTP para reemplazar los datos mock
3. Agregar Angular Material para componentes UI
4. Implementar guards para proteger rutas
5. Agregar validación de formularios con Angular Reactive Forms

¡El maquetado está completo y listo para la migración a Angular!