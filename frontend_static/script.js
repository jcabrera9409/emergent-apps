// Mock data for demonstration
// NOTA: Todas las credenciales aquí son datos de ejemplo/prueba para demostración
// No son claves reales y no deben usarse en producción
const mockData = {
    user: {
        id: "1",
        username: "juan_dev",
        email: "juan@developer.com",
        full_name: "Juan Developer"
    },
    namespaces: [
        {
            id: "1",
            name: "Desarrollo",
            description: "Credenciales para el entorno de desarrollo",
            credentials_count: 5,
            created_at: "2024-01-15T10:30:00Z"
        },
        {
            id: "2",
            name: "Producción",
            description: "Credenciales para el entorno de producción",
            credentials_count: 4,
            created_at: "2024-01-16T14:20:00Z"
        },
        {
            id: "3",
            name: "APIs Externas",
            description: "Keys y tokens para APIs de terceros",
            credentials_count: 3,
            created_at: "2024-01-17T09:15:00Z"
        }
    ],
    credentials: {
        "1": [
            {
                id: "1",
                namespace_id: "1",
                title: "Base de Datos Dev",
                credential_type: "username_password",
                username: "dev_user",
                password: "dev_password_123",
                notes: "Credenciales para la base de datos de desarrollo",
                created_at: "2024-01-15T10:35:00Z"
            },
            {
                id: "2",
                namespace_id: "1",
                title: "API Key Stripe Test",
                credential_type: "api_key",
                api_key: "test_api_key_demo_not_real_1234567890abcdef",
                notes: "Clave de prueba para Stripe",
                created_at: "2024-01-15T11:00:00Z"
            },
            {
                id: "3",
                namespace_id: "1",
                title: "JWT Secret",
                credential_type: "token",
                token: "demo_jwt_token_not_real_header_payload_signature_ejemplo",
                notes: "Token JWT para desarrollo",
                created_at: "2024-01-15T12:00:00Z"
            },
            {
                id: "4",
                namespace_id: "1",
                title: "Configuración Docker",
                credential_type: "file",
                file_name: "docker-compose.yml",
                file_content: "version: '3.8'\nservices:\n  web:\n    build: .\n    ports:\n      - \"5000:5000\"\n  db:\n    image: postgres:13\n    environment:\n      POSTGRES_PASSWORD: dev_password",
                notes: "Configuración de Docker para desarrollo",
                created_at: "2024-01-15T13:00:00Z"
            },
            {
                id: "5",
                namespace_id: "1",
                title: "SSH Key Servidor Dev",
                credential_type: "file",
                file_name: "id_rsa",
                file_content: "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA2L8gF8r9kJ5...\n-----END RSA PRIVATE KEY-----",
                notes: "Clave SSH para acceso al servidor de desarrollo",
                created_at: "2024-01-15T14:00:00Z"
            }
        ],
        "2": [
            {
                id: "6",
                namespace_id: "2",
                title: "Base de Datos Prod",
                credential_type: "username_password",
                username: "prod_user",
                password: "super_secure_prod_password_2024!",
                notes: "Credenciales para la base de datos de producción",
                created_at: "2024-01-16T14:25:00Z"
            },
            {
                id: "7",
                namespace_id: "2",
                title: "API Key Stripe Live",
                credential_type: "api_key",
                api_key: "live_api_key_demo_not_real_9876543210fedcba",
                notes: "Clave en vivo para Stripe",
                created_at: "2024-01-16T15:00:00Z"
            },
            {
                id: "8",
                namespace_id: "2",
                title: "Certificado SSL",
                credential_type: "file",
                file_name: "ssl_certificate.pem",
                file_content: "-----BEGIN CERTIFICATE-----\nMIIDXTCCAkWgAwIBAgIJAKoK/hL...\n-----END CERTIFICATE-----",
                notes: "Certificado SSL para el dominio de producción",
                created_at: "2024-01-16T16:00:00Z"
            },
            {
                id: "9",
                namespace_id: "2",
                title: "Token Monitoring",
                credential_type: "token",
                token: "demo_bearer_token_not_real_monitoring_ejemplo_abcd1234",
                notes: "Token para el sistema de monitoreo",
                created_at: "2024-01-16T17:00:00Z"
            }
        ],
        "3": [
            {
                id: "10",
                namespace_id: "3",
                title: "OpenAI API",
                credential_type: "api_key",
                api_key: "demo_openai_key_not_real_abcdef123456",
                notes: "API Key para OpenAI GPT",
                created_at: "2024-01-17T09:20:00Z"
            },
            {
                id: "11",
                namespace_id: "3",
                title: "SendGrid",
                credential_type: "api_key",
                api_key: "demo_sendgrid_key_not_real_xyz789",
                notes: "API Key para SendGrid email service",
                created_at: "2024-01-17T10:00:00Z"
            },
            {
                id: "12",
                namespace_id: "3",
                title: "AWS Credentials",
                credential_type: "file",
                file_name: "aws_credentials.json",
                file_content: "{\n  \"accessKeyId\": \"EJEMPLO_ACCESS_KEY_ID_123456\",\n  \"secretAccessKey\": \"ejemplo_secret_access_key_abcdefghijklmnop\",\n  \"region\": \"us-east-1\"\n}",
                notes: "Credenciales de AWS para S3 y otros servicios",
                created_at: "2024-01-17T11:00:00Z"
            }
        ]
    }
};

// Application state
let currentUser = null;
let currentNamespace = null;
let isLogin = true;

// DOM elements
const elements = {
    loading: document.getElementById('loading'),
    authForm: document.getElementById('auth-form'),
    dashboard: document.getElementById('dashboard'),
    
    // Auth form elements
    authTitle: document.getElementById('auth-title'),
    authFormElement: document.getElementById('auth-form-element'),
    authSubmitBtn: document.getElementById('auth-submit-btn'),
    authSubmitText: document.getElementById('auth-submit-text'),
    authToggleBtn: document.getElementById('auth-toggle-btn'),
    authToggleText: document.getElementById('auth-toggle-text'),
    emailField: document.getElementById('email-field'),
    fullnameField: document.getElementById('fullname-field'),
    errorMessage: document.getElementById('error-message'),
    errorText: document.getElementById('error-text'),
    
    // Dashboard elements
    userName: document.getElementById('user-name'),
    logoutBtn: document.getElementById('logout-btn'),
    totalNamespaces: document.getElementById('total-namespaces'),
    totalCredentials: document.getElementById('total-credentials'),
    
    // Tab elements
    namespacesTab: document.getElementById('namespaces-tab'),
    credentialsTab: document.getElementById('credentials-tab'),
    selectedNamespaceName: document.getElementById('selected-namespace-name'),
    namespacesContent: document.getElementById('namespaces-content'),
    credentialsContent: document.getElementById('credentials-content'),
    
    // Content elements
    namespacesGrid: document.getElementById('namespaces-grid'),
    credentialsGrid: document.getElementById('credentials-grid'),
    credentialsLoading: document.getElementById('credentials-loading'),
    currentNamespaceName: document.getElementById('current-namespace-name'),
    
    // Modal elements
    namespaceModal: document.getElementById('namespace-modal'),
    credentialModal: document.getElementById('credential-modal'),
    credentialDetailModal: document.getElementById('credential-detail-modal'),
    
    // Buttons
    createNamespaceBtn: document.getElementById('create-namespace-btn'),
    createCredentialBtn: document.getElementById('create-credential-btn'),
    cancelNamespaceBtn: document.getElementById('cancel-namespace-btn'),
    cancelCredentialBtn: document.getElementById('cancel-credential-btn'),
    closeDetailBtn: document.getElementById('close-detail-btn'),
    
    // Forms
    namespaceForm: document.getElementById('namespace-form'),
    credentialForm: document.getElementById('credential-form'),
    
    // Form fields
    namespaceName: document.getElementById('namespace-name'),
    namespaceDescription: document.getElementById('namespace-description'),
    credentialTitle: document.getElementById('credential-title'),
    credentialType: document.getElementById('credential-type'),
    credentialUsername: document.getElementById('credential-username'),
    credentialPassword: document.getElementById('credential-password'),
    credentialApiKey: document.getElementById('credential-api-key'),
    credentialToken: document.getElementById('credential-token'),
    credentialFileName: document.getElementById('credential-file-name'),
    credentialFileContent: document.getElementById('credential-file-content'),
    credentialNotes: document.getElementById('credential-notes'),
    
    // Credential type fields
    usernamePasswordFields: document.getElementById('username-password-fields'),
    apiKeyFields: document.getElementById('api-key-fields'),
    tokenFields: document.getElementById('token-fields'),
    fileFields: document.getElementById('file-fields'),
    
    // Detail modal
    detailTitle: document.getElementById('detail-title'),
    credentialDetailContent: document.getElementById('credential-detail-content')
};

// Utility functions
function showElement(element) {
    element.classList.remove('hidden');
}

function hideElement(element) {
    element.classList.add('hidden');
}

function showNotification(message, type = 'info') {
    const notification = document.createElement('div');
    notification.className = `notification notification-${type}`;
    
    const icon = type === 'success' ? '✅' : type === 'error' ? '❌' : type === 'warning' ? '⚠️' : 'ℹ️';
    
    notification.innerHTML = `
        <div class="flex items-center">
            <span class="text-lg mr-2">${icon}</span>
            <span class="text-sm font-medium">${message}</span>
        </div>
    `;
    
    document.body.appendChild(notification);
    
    setTimeout(() => {
        notification.remove();
    }, 3000);
}

function copyToClipboard(text) {
    navigator.clipboard.writeText(text).then(() => {
        showNotification('Copiado al portapapeles', 'success');
    }).catch(() => {
        showNotification('Error al copiar', 'error');
    });
}

function formatDate(dateString) {
    const date = new Date(dateString);
    return date.toLocaleDateString('es-ES', {
        year: 'numeric',
        month: 'long',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
    });
}

function generateId() {
    return Date.now().toString() + Math.random().toString(36).substr(2, 9);
}

// Auth functions
function toggleAuthMode() {
    isLogin = !isLogin;
    
    if (isLogin) {
        elements.authTitle.textContent = 'Iniciar Sesión';
        elements.authSubmitText.textContent = 'Iniciar Sesión';
        elements.authToggleText.textContent = '¿No tienes cuenta? Regístrate';
        hideElement(elements.emailField);
        hideElement(elements.fullnameField);
    } else {
        elements.authTitle.textContent = 'Crear Cuenta';
        elements.authSubmitText.textContent = 'Crear Cuenta';
        elements.authToggleText.textContent = '¿Ya tienes cuenta? Inicia sesión';
        showElement(elements.emailField);
        showElement(elements.fullnameField);
    }
}

function handleAuth(event) {
    event.preventDefault();
    
    const formData = new FormData(elements.authFormElement);
    const username = formData.get('username');
    const password = formData.get('password');
    
    if (!username || !password) {
        showError('Por favor, completa todos los campos requeridos');
        return;
    }
    
    if (isLogin) {
        // Simulate login
        if (username === 'admin' && password === 'admin') {
            currentUser = mockData.user;
            showDashboard();
        } else {
            showError('Usuario o contraseña incorrectos');
        }
    } else {
        // Simulate registration
        const email = formData.get('email');
        const fullName = formData.get('full_name');
        
        if (!email || !fullName) {
            showError('Por favor, completa todos los campos requeridos');
            return;
        }
        
        currentUser = {
            id: generateId(),
            username: username,
            email: email,
            full_name: fullName
        };
        
        showNotification('Cuenta creada exitosamente', 'success');
        showDashboard();
    }
}

function showError(message) {
    elements.errorText.textContent = message;
    showElement(elements.errorMessage);
}

function hideError() {
    hideElement(elements.errorMessage);
}

function logout() {
    currentUser = null;
    currentNamespace = null;
    hideElement(elements.dashboard);
    showElement(elements.authForm);
    elements.authFormElement.reset();
    hideError();
}

// Dashboard functions
function showDashboard() {
    hideElement(elements.authForm);
    hideElement(elements.loading);
    showElement(elements.dashboard);
    
    elements.userName.textContent = currentUser.full_name;
    
    updateStats();
    loadNamespaces();
    showNamespacesTab();
}

function updateStats() {
    const totalNamespaces = mockData.namespaces.length;
    const totalCredentials = Object.values(mockData.credentials).flat().length;
    
    elements.totalNamespaces.textContent = totalNamespaces;
    elements.totalCredentials.textContent = totalCredentials;
}

function showNamespacesTab() {
    elements.namespacesTab.classList.add('border-indigo-500', 'text-indigo-600');
    elements.namespacesTab.classList.remove('border-transparent', 'text-gray-500');
    
    elements.credentialsTab.classList.remove('border-indigo-500', 'text-indigo-600');
    elements.credentialsTab.classList.add('border-transparent', 'text-gray-500');
    
    showElement(elements.namespacesContent);
    hideElement(elements.credentialsContent);
}

function showCredentialsTab() {
    elements.credentialsTab.classList.add('border-indigo-500', 'text-indigo-600');
    elements.credentialsTab.classList.remove('border-transparent', 'text-gray-500');
    
    elements.namespacesTab.classList.remove('border-indigo-500', 'text-indigo-600');
    elements.namespacesTab.classList.add('border-transparent', 'text-gray-500');
    
    hideElement(elements.namespacesContent);
    showElement(elements.credentialsContent);
}

// Namespace functions
function loadNamespaces() {
    elements.namespacesGrid.innerHTML = '';
    
    mockData.namespaces.forEach(namespace => {
        const card = createNamespaceCard(namespace);
        elements.namespacesGrid.appendChild(card);
    });
}

function createNamespaceCard(namespace) {
    const card = document.createElement('div');
    card.className = 'bg-white rounded-lg shadow p-6 card-hover';
    
    card.innerHTML = `
        <div class="flex justify-between items-start mb-3">
            <h3 class="text-lg font-medium text-gray-900">${namespace.name}</h3>
            <button class="text-red-600 hover:text-red-800 delete-namespace-btn" data-namespace-id="${namespace.id}">
                <svg class="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"/>
                </svg>
            </button>
        </div>
        <p class="text-gray-600 text-sm mb-4">${namespace.description}</p>
        <div class="flex justify-between items-center">
            <span class="text-sm text-gray-500">${namespace.credentials_count} credenciales</span>
            <button class="text-indigo-600 hover:text-indigo-800 text-sm font-medium view-credentials-btn" data-namespace-id="${namespace.id}">
                Ver credenciales →
            </button>
        </div>
    `;
    
    return card;
}

function handleNamespaceClick(event) {
    if (event.target.classList.contains('delete-namespace-btn') || event.target.closest('.delete-namespace-btn')) {
        const namespaceId = event.target.closest('.delete-namespace-btn').dataset.namespaceId;
        deleteNamespace(namespaceId);
    } else if (event.target.classList.contains('view-credentials-btn') || event.target.closest('.view-credentials-btn')) {
        const namespaceId = event.target.closest('.view-credentials-btn').dataset.namespaceId;
        selectNamespace(namespaceId);
    }
}

function selectNamespace(namespaceId) {
    const namespace = mockData.namespaces.find(ns => ns.id === namespaceId);
    if (namespace) {
        currentNamespace = namespace;
        elements.currentNamespaceName.textContent = namespace.name;
        elements.selectedNamespaceName.textContent = `(${namespace.name})`;
        showElement(elements.selectedNamespaceName);
        
        showCredentialsTab();
        loadCredentials(namespaceId);
    }
}

function deleteNamespace(namespaceId) {
    if (confirm('¿Estás seguro? Esto eliminará todas las credenciales del namespace.')) {
        const index = mockData.namespaces.findIndex(ns => ns.id === namespaceId);
        if (index > -1) {
            mockData.namespaces.splice(index, 1);
            delete mockData.credentials[namespaceId];
            
            showNotification('Namespace eliminado exitosamente', 'success');
            updateStats();
            loadNamespaces();
            
            if (currentNamespace && currentNamespace.id === namespaceId) {
                currentNamespace = null;
                showNamespacesTab();
            }
        }
    }
}

function openNamespaceModal() {
    showElement(elements.namespaceModal);
    elements.namespaceForm.reset();
}

function closeNamespaceModal() {
    hideElement(elements.namespaceModal);
}

function handleNamespaceSubmit(event) {
    event.preventDefault();
    
    const formData = new FormData(elements.namespaceForm);
    const name = formData.get('name');
    const description = formData.get('description');
    
    if (!name) {
        showNotification('El nombre es requerido', 'error');
        return;
    }
    
    const newNamespace = {
        id: generateId(),
        name: name,
        description: description || '',
        credentials_count: 0,
        created_at: new Date().toISOString()
    };
    
    mockData.namespaces.push(newNamespace);
    mockData.credentials[newNamespace.id] = [];
    
    showNotification('Namespace creado exitosamente', 'success');
    updateStats();
    loadNamespaces();
    closeNamespaceModal();
}

// Credential functions
function loadCredentials(namespaceId) {
    elements.credentialsGrid.innerHTML = '';
    showElement(elements.credentialsLoading);
    
    // Simulate loading delay
    setTimeout(() => {
        hideElement(elements.credentialsLoading);
        
        const credentials = mockData.credentials[namespaceId] || [];
        
        if (credentials.length === 0) {
            elements.credentialsGrid.innerHTML = `
                <div class="col-span-full text-center py-12">
                    <div class="text-gray-400 mb-4">
                        <svg class="mx-auto h-12 w-12" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1721 9z"/>
                        </svg>
                    </div>
                    <p class="text-gray-500 text-lg">No hay credenciales en este namespace</p>
                    <p class="text-gray-400 text-sm mt-2">Crea tu primera credencial para empezar</p>
                </div>
            `;
        } else {
            credentials.forEach(credential => {
                const card = createCredentialCard(credential);
                elements.credentialsGrid.appendChild(card);
            });
        }
    }, 500);
}

function createCredentialCard(credential) {
    const card = document.createElement('div');
    card.className = 'bg-white rounded-lg shadow p-6 card-hover';
    
    const typeLabels = {
        'username_password': 'Usuario/Contraseña',
        'api_key': 'API Key',
        'token': 'Token',
        'file': 'Archivo'
    };
    
    card.innerHTML = `
        <div class="flex justify-between items-start mb-3">
            <h3 class="text-lg font-medium text-gray-900">${credential.title}</h3>
            <button class="text-red-600 hover:text-red-800 delete-credential-btn" data-credential-id="${credential.id}">
                <svg class="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"/>
                </svg>
            </button>
        </div>
        <div class="space-y-2">
            <p class="text-sm text-gray-600">
                <span class="font-medium">Tipo:</span> ${typeLabels[credential.credential_type]}
            </p>
            ${credential.username ? `
                <p class="text-sm text-gray-600">
                    <span class="font-medium">Usuario:</span> ${credential.username}
                </p>
            ` : ''}
            ${credential.file_name ? `
                <p class="text-sm text-gray-600">
                    <span class="font-medium">Archivo:</span> ${credential.file_name}
                </p>
            ` : ''}
            ${credential.notes ? `
                <p class="text-sm text-gray-600">
                    <span class="font-medium">Notas:</span> ${credential.notes}
                </p>
            ` : ''}
        </div>
        <button class="mt-4 w-full bg-gray-100 hover:bg-gray-200 text-gray-700 py-2 px-4 rounded-md text-sm font-medium view-detail-btn" data-credential-id="${credential.id}">
            Ver Detalles
        </button>
    `;
    
    return card;
}

function handleCredentialClick(event) {
    if (event.target.classList.contains('delete-credential-btn') || event.target.closest('.delete-credential-btn')) {
        const credentialId = event.target.closest('.delete-credential-btn').dataset.credentialId;
        deleteCredential(credentialId);
    } else if (event.target.classList.contains('view-detail-btn') || event.target.closest('.view-detail-btn')) {
        const credentialId = event.target.closest('.view-detail-btn').dataset.credentialId;
        showCredentialDetail(credentialId);
    }
}

function deleteCredential(credentialId) {
    if (confirm('¿Estás seguro de que quieres eliminar esta credencial?')) {
        const namespaceCredentials = mockData.credentials[currentNamespace.id];
        const index = namespaceCredentials.findIndex(cred => cred.id === credentialId);
        
        if (index > -1) {
            namespaceCredentials.splice(index, 1);
            
            // Update namespace credentials count
            const namespace = mockData.namespaces.find(ns => ns.id === currentNamespace.id);
            if (namespace) {
                namespace.credentials_count--;
            }
            
            showNotification('Credencial eliminada exitosamente', 'success');
            updateStats();
            loadCredentials(currentNamespace.id);
            loadNamespaces();
        }
    }
}

function showCredentialDetail(credentialId) {
    const credential = mockData.credentials[currentNamespace.id].find(cred => cred.id === credentialId);
    if (credential) {
        elements.detailTitle.textContent = credential.title;
        
        let detailContent = `
            <div>
                <label class="block text-sm font-medium text-gray-700">Tipo</label>
                <p class="mt-1 text-sm text-gray-900">${credential.credential_type}</p>
            </div>
        `;
        
        if (credential.username) {
            detailContent += `
                <div>
                    <label class="block text-sm font-medium text-gray-700">Usuario</label>
                    <div class="mt-1 flex items-center space-x-2">
                        <code class="px-2 py-1 bg-gray-100 rounded text-sm">${credential.username}</code>
                        <button class="copy-btn" onclick="copyToClipboard('${credential.username}')">
                            <svg class="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/>
                            </svg>
                        </button>
                    </div>
                </div>
            `;
        }
        
        if (credential.password) {
            detailContent += `
                <div>
                    <label class="block text-sm font-medium text-gray-700">Contraseña</label>
                    <div class="mt-1 flex items-center space-x-2">
                        <code class="px-2 py-1 bg-gray-100 rounded text-sm">${credential.password}</code>
                        <button class="copy-btn" onclick="copyToClipboard('${credential.password}')">
                            <svg class="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/>
                            </svg>
                        </button>
                    </div>
                </div>
            `;
        }
        
        if (credential.api_key) {
            detailContent += `
                <div>
                    <label class="block text-sm font-medium text-gray-700">API Key</label>
                    <div class="mt-1 flex items-center space-x-2">
                        <code class="px-2 py-1 bg-gray-100 rounded text-sm break-all">${credential.api_key}</code>
                        <button class="copy-btn" onclick="copyToClipboard('${credential.api_key}')">
                            <svg class="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/>
                            </svg>
                        </button>
                    </div>
                </div>
            `;
        }
        
        if (credential.token) {
            detailContent += `
                <div>
                    <label class="block text-sm font-medium text-gray-700">Token</label>
                    <div class="mt-1 flex items-center space-x-2">
                        <code class="px-2 py-1 bg-gray-100 rounded text-sm break-all">${credential.token}</code>
                        <button class="copy-btn" onclick="copyToClipboard('${credential.token}')">
                            <svg class="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/>
                            </svg>
                        </button>
                    </div>
                </div>
            `;
        }
        
        if (credential.file_name) {
            detailContent += `
                <div>
                    <label class="block text-sm font-medium text-gray-700">Nombre del archivo</label>
                    <p class="mt-1 text-sm text-gray-900">${credential.file_name}</p>
                </div>
            `;
        }
        
        if (credential.file_content) {
            detailContent += `
                <div>
                    <label class="block text-sm font-medium text-gray-700">Contenido del archivo</label>
                    <div class="mt-1 flex items-start space-x-2">
                        <pre class="px-2 py-1 bg-gray-100 rounded text-sm whitespace-pre-wrap flex-1">${credential.file_content}</pre>
                        <button class="copy-btn" onclick="copyToClipboard('${credential.file_content.replace(/'/g, "\\'")}')">
                            <svg class="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/>
                            </svg>
                        </button>
                    </div>
                </div>
            `;
        }
        
        if (credential.notes) {
            detailContent += `
                <div>
                    <label class="block text-sm font-medium text-gray-700">Notas</label>
                    <p class="mt-1 text-sm text-gray-900">${credential.notes}</p>
                </div>
            `;
        }
        
        detailContent += `
            <div class="text-xs text-gray-500 pt-4 border-t">
                <p>Creado: ${formatDate(credential.created_at)}</p>
                <p>Actualizado: ${formatDate(credential.updated_at || credential.created_at)}</p>
            </div>
        `;
        
        elements.credentialDetailContent.innerHTML = detailContent;
        showElement(elements.credentialDetailModal);
    }
}

function openCredentialModal() {
    if (!currentNamespace) {
        showNotification('Selecciona un namespace primero', 'warning');
        return;
    }
    
    showElement(elements.credentialModal);
    elements.credentialForm.reset();
    updateCredentialFields();
}

function closeCredentialModal() {
    hideElement(elements.credentialModal);
}

function closeCredentialDetailModal() {
    hideElement(elements.credentialDetailModal);
}

function updateCredentialFields() {
    const credentialType = elements.credentialType.value;
    
    // Hide all fields first
    hideElement(elements.usernamePasswordFields);
    hideElement(elements.apiKeyFields);
    hideElement(elements.tokenFields);
    hideElement(elements.fileFields);
    
    // Show relevant fields based on type
    switch (credentialType) {
        case 'username_password':
            showElement(elements.usernamePasswordFields);
            break;
        case 'api_key':
            showElement(elements.apiKeyFields);
            break;
        case 'token':
            showElement(elements.tokenFields);
            break;
        case 'file':
            showElement(elements.fileFields);
            break;
    }
}

function handleCredentialSubmit(event) {
    event.preventDefault();
    
    const formData = new FormData(elements.credentialForm);
    const title = formData.get('title');
    const type = formData.get('type');
    
    if (!title) {
        showNotification('El título es requerido', 'error');
        return;
    }
    
    const newCredential = {
        id: generateId(),
        namespace_id: currentNamespace.id,
        title: title,
        credential_type: type,
        notes: formData.get('notes') || '',
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString()
    };
    
    // Add type-specific fields
    switch (type) {
        case 'username_password':
            newCredential.username = formData.get('username');
            newCredential.password = formData.get('password');
            break;
        case 'api_key':
            newCredential.api_key = formData.get('api_key');
            break;
        case 'token':
            newCredential.token = formData.get('token');
            break;
        case 'file':
            newCredential.file_name = formData.get('file_name');
            newCredential.file_content = formData.get('file_content');
            break;
    }
    
    // Add credential to mock data
    if (!mockData.credentials[currentNamespace.id]) {
        mockData.credentials[currentNamespace.id] = [];
    }
    mockData.credentials[currentNamespace.id].push(newCredential);
    
    // Update namespace credentials count
    const namespace = mockData.namespaces.find(ns => ns.id === currentNamespace.id);
    if (namespace) {
        namespace.credentials_count++;
    }
    
    showNotification('Credencial creada exitosamente', 'success');
    updateStats();
    loadCredentials(currentNamespace.id);
    loadNamespaces();
    closeCredentialModal();
}

// Event listeners
document.addEventListener('DOMContentLoaded', function() {
    // Hide loading and show auth form
    setTimeout(() => {
        hideElement(elements.loading);
        showElement(elements.authForm);
    }, 1000);
    
    // Auth form event listeners
    elements.authToggleBtn.addEventListener('click', toggleAuthMode);
    elements.authFormElement.addEventListener('submit', handleAuth);
    
    // Dashboard event listeners
    elements.logoutBtn.addEventListener('click', logout);
    elements.namespacesTab.addEventListener('click', showNamespacesTab);
    elements.credentialsTab.addEventListener('click', showCredentialsTab);
    
    // Namespace event listeners
    elements.createNamespaceBtn.addEventListener('click', openNamespaceModal);
    elements.cancelNamespaceBtn.addEventListener('click', closeNamespaceModal);
    elements.namespaceForm.addEventListener('submit', handleNamespaceSubmit);
    elements.namespacesGrid.addEventListener('click', handleNamespaceClick);
    
    // Credential event listeners
    elements.createCredentialBtn.addEventListener('click', openCredentialModal);
    elements.cancelCredentialBtn.addEventListener('click', closeCredentialModal);
    elements.closeDetailBtn.addEventListener('click', closeCredentialDetailModal);
    elements.credentialForm.addEventListener('submit', handleCredentialSubmit);
    elements.credentialType.addEventListener('change', updateCredentialFields);
    elements.credentialsGrid.addEventListener('click', handleCredentialClick);
    
    // Close modals when clicking outside
    elements.namespaceModal.addEventListener('click', function(e) {
        if (e.target === elements.namespaceModal) {
            closeNamespaceModal();
        }
    });
    
    elements.credentialModal.addEventListener('click', function(e) {
        if (e.target === elements.credentialModal) {
            closeCredentialModal();
        }
    });
    
    elements.credentialDetailModal.addEventListener('click', function(e) {
        if (e.target === elements.credentialDetailModal) {
            closeCredentialDetailModal();
        }
    });
});

// Make copyToClipboard available globally
window.copyToClipboard = copyToClipboard;