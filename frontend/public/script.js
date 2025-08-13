// Mock data and global variables
let currentPage = 'home';
let currentProductImageIndex = 0;
let currentDetailImageIndex = 0;
let selectedProduct = null;
let currentSort = 'default';
let currentFilter = { category: '', subcategory: '' };
let filteredProducts = [];

// Mock products data
const products = [
    {
        id: 1,
        name: "Sofá Moderno Amarillo",
        category: "Sala",
        subcategory: "Sofás",
        originalPrice: 1200,
        discountPrice: 950,
        discount: 21,
        description: "Sofá moderno de diseño contemporáneo perfecto para espacios actuales.",
        technicalDescription: "Dimensiones: 200cm x 90cm x 85cm. Estructura de madera maciza con relleno de espuma de alta densidad.",
        images: [
            "https://images.unsplash.com/photo-1586023492125-27b2c045efd7?crop=entropy&cs=srgb&fm=jpg&ixid=M3w3NTY2Nzh8MHwxfHNlYXJjaHwxfHxmdXJuaXR1cmV8ZW58MHx8fHwxNzU1MDU0MjgzfDA&ixlib=rb-4.1.0&q=85",
            "https://images.unsplash.com/photo-1524758631624-e2822e304c36?crop=entropy&cs=srgb&fm=jpg&ixid=M3w3NTY2Nzh8MHwxfHNlYXJjaHwyfHxmdXJuaXR1cmV8ZW58MHx8fHwxNzU1MDU0MjgzfDA&ixlib=rb-4.1.0&q=85"
        ],
        stock: 5
    },
    {
        id: 2,
        name: "Sofá Rojo Clásico",
        category: "Sala",
        subcategory: "Sofás",
        originalPrice: 1500,
        discountPrice: 1200,
        discount: 20,
        description: "Sofá clásico en tela roja de alta calidad, ideal para espacios elegantes.",
        technicalDescription: "Dimensiones: 220cm x 95cm x 90cm. Estructura reforzada con tapizado en tela premium.",
        images: [
            "https://images.unsplash.com/photo-1567016432779-094069958ea5?crop=entropy&cs=srgb&fm=jpg&ixid=M3w3NTY2Nzh8MHwxfHNlYXJjaHwzfHxmdXJuaXR1cmV8ZW58MHx8fHwxNzU1MDU0MjgzfDA&ixlib=rb-4.1.0&q=85",
            "https://images.unsplash.com/photo-1555041469-a586c61ea9bc?crop=entropy&cs=srgb&fm=jpg&ixid=M3w3NTY2Nzh8MHwxfHNlYXJjaHw0fHxmdXJuaXR1cmV8ZW58MHx8fHwxNzU1MDU0MjgzfDA&ixlib=rb-4.1.0&q=85"
        ],
        stock: 3
    },
    {
        id: 3,
        name: "Sofá Verde Elegante",
        category: "Sala",
        subcategory: "Sofás",
        originalPrice: 1350,
        discountPrice: 1100,
        discount: 18,
        description: "Sofá en tela verde con diseño moderno y cómodo.",
        technicalDescription: "Dimensiones: 210cm x 88cm x 82cm. Cojines desmontables para fácil limpieza.",
        images: [
            "https://images.unsplash.com/photo-1555041469-a586c61ea9bc?crop=entropy&cs=srgb&fm=jpg&ixid=M3w3NTY2Nzh8MHwxfHNlYXJjaHw0fHxmdXJuaXR1cmV8ZW58MHx8fHwxNzU1MDU0MjgzfDA&ixlib=rb-4.1.0&q=85",
            "https://images.pexels.com/photos/1350789/pexels-photo-1350789.jpeg"
        ],
        stock: 7
    },
    {
        id: 4,
        name: "Aparador Moderno",
        category: "Comedor",
        subcategory: "Aparadores",
        originalPrice: 800,
        discountPrice: 650,
        discount: 19,
        description: "Aparador moderno con acabado en madera natural.",
        technicalDescription: "Dimensiones: 160cm x 45cm x 80cm. Madera maciza con herrajes de primera calidad.",
        images: [
            "https://images.pexels.com/photos/245208/pexels-photo-245208.jpeg",
            "https://images.unsplash.com/photo-1643902917449-98c7ef8c9685?crop=entropy&cs=srgb&fm=jpg&ixid=M3w3NTY2NzR8MHwxfHNlYXJjaHwxfHxzaG93cm9vbXxlbnwwfHx8fDE3NTUwNTQyODl8MA&ixlib=rb-4.1.0&q=85"
        ],
        stock: 4
    },
    {
        id: 5,
        name: "Sofá Cuero Marrón",
        category: "Sala",
        subcategory: "Sofás",
        originalPrice: 2000,
        discountPrice: 1600,
        discount: 20,
        description: "Sofá de cuero genuino en tono marrón, tres plazas.",
        technicalDescription: "Dimensiones: 230cm x 100cm x 95cm. Cuero 100% genuino con estructura reforzada.",
        images: [
            "https://images.unsplash.com/photo-1540574163026-643ea20ade25?crop=entropy&cs=srgb&fm=jpg&ixid=M3w3NTY2Nzh8MHwxfHNlYXJjaHwyfHxzb2ZhfGVufDB8fHx8MTc1NTA1NDI5NXww&ixlib=rb-4.1.0&q=85",
            "https://images.unsplash.com/photo-1493663284031-b7e3aefcae8e?crop=entropy&cs=srgb&fm=jpg&ixid=M3w3NTY2Nzh8MHwxfHNlYXJjaHw0fHxzb2ZhfGVufDB8fHx8MTc1NTA1NDI5NXww&ixlib=rb-4.1.0&q=85"
        ],
        stock: 2
    },
    {
        id: 6,
        name: "Sofá Blanco Premium",
        category: "Sala",
        subcategory: "Sofás",
        originalPrice: 1800,
        discountPrice: 1440,
        discount: 20,
        description: "Sofá blanco con tapizado premium y diseño elegante.",
        technicalDescription: "Dimensiones: 215cm x 92cm x 88cm. Tapizado acolchado con tecnología anti-manchas.",
        images: [
            "https://images.pexels.com/photos/3757055/pexels-photo-3757055.jpeg",
            "https://images.pexels.com/photos/276583/pexels-photo-276583.jpeg"
        ],
        stock: 6
    },
    {
        id: 7,
        name: "Sillas Modernas Coloridas",
        category: "Comedor",
        subcategory: "Sillas",
        originalPrice: 300,
        discountPrice: 240,
        discount: 20,
        description: "Set de sillas modernas en colores vibrantes para comedor.",
        technicalDescription: "Dimensiones por silla: 45cm x 50cm x 80cm. Estructura metálica con asiento acolchado.",
        images: [
            "https://images.pexels.com/photos/1350789/pexels-photo-1350789.jpeg",
            "https://images.pexels.com/photos/2127039/pexels-photo-2127039.jpeg"
        ],
        stock: 10
    }
];

// Categories data
const categories = [
    {
        id: 1,
        name: "Sala",
        subcategories: ["Sofás", "Mesas de Centro", "Estantes", "Sillones"]
    },
    {
        id: 2,
        name: "Comedor",
        subcategories: ["Mesas", "Sillas", "Vitrinas", "Aparadores"]
    },
    {
        id: 3,
        name: "Dormitorio",
        subcategories: ["Camas", "Closets", "Mesas de Noche"]
    }
];

// Initialize the application
document.addEventListener('DOMContentLoaded', function() {
    filteredProducts = [...products];
    updateCartBadge();
    setupMobileMenu();
    populateSidebarCategories();
    renderProducts();
});

// Navigation functions
function showPage(page) {
    // Hide all pages
    const pages = document.querySelectorAll('.page-content');
    pages.forEach(p => p.classList.add('hidden'));
    
    // Show selected page
    const targetPage = document.getElementById(page + '-page');
    if (targetPage) {
        targetPage.classList.remove('hidden');
        currentPage = page;
        
        // Initialize tienda page if selected
        if (page === 'tienda') {
            renderProducts();
        }
    }
}

// Mobile menu setup
function setupMobileMenu() {
    const mobileMenuBtn = document.getElementById('mobile-menu-btn');
    const mobileMenu = document.getElementById('mobile-menu');
    
    if (mobileMenuBtn && mobileMenu) {
        mobileMenuBtn.addEventListener('click', function() {
            mobileMenu.classList.toggle('hidden');
        });
    }
}

// Cart functions
function getCartItems() {
    return JSON.parse(localStorage.getItem('cartItems') || '[]');
}

function saveCartItems(items) {
    localStorage.setItem('cartItems', JSON.stringify(items));
    updateCartBadge();
}

function updateCartBadge() {
    const cartItems = getCartItems();
    const totalItems = cartItems.reduce((sum, item) => sum + item.quantity, 0);
    const badge = document.getElementById('cart-badge');
    
    if (totalItems > 0) {
        badge.textContent = totalItems;
        badge.classList.remove('hidden');
    } else {
        badge.classList.add('hidden');
    }
}

function addToCart(product, quantity = 1, material = 'Tapiz Babilonia', materialSample = 'Rojo') {
    const cartItems = getCartItems();
    const existingItemIndex = cartItems.findIndex(item => 
        item.id === product.id && 
        item.material === material && 
        item.materialSample === materialSample
    );

    if (existingItemIndex !== -1) {
        cartItems[existingItemIndex].quantity += quantity;
    } else {
        cartItems.push({
            ...product,
            quantity,
            material,
            materialSample,
            cartId: Date.now() + Math.random()
        });
    }

    saveCartItems(cartItems);
    showNotification(`${product.name} agregado al carrito`);
}

function removeFromCart(cartId) {
    const cartItems = getCartItems();
    const updatedItems = cartItems.filter(item => item.cartId !== cartId);
    saveCartItems(updatedItems);
    renderCartContent();
}

function updateCartQuantity(cartId, quantity) {
    const cartItems = getCartItems();
    const itemIndex = cartItems.findIndex(item => item.cartId === cartId);
    
    if (itemIndex !== -1) {
        if (quantity > 0) {
            cartItems[itemIndex].quantity = quantity;
        } else {
            cartItems.splice(itemIndex, 1);
        }
        saveCartItems(cartItems);
        renderCartContent();
    }
}

// Cart modal functions
function openCart() {
    document.getElementById('cart-modal').classList.remove('hidden');
    renderCartContent();
}

function closeCart() {
    document.getElementById('cart-modal').classList.add('hidden');
}

function renderCartContent() {
    const cartItems = getCartItems();
    const cartContent = document.getElementById('cart-content');
    
    if (cartItems.length === 0) {
        cartContent.innerHTML = `
            <div class="text-center py-8">
                <p class="text-gray-500 mb-4">Tu carrito está vacío</p>
                <button onclick="closeCart()" class="border border-gray-300 text-gray-700 px-4 py-2 rounded hover:bg-gray-100 transition-colors">
                    Continuar Comprando
                </button>
            </div>
        `;
        return;
    }

    const subtotal = cartItems.reduce((total, item) => total + (item.discountPrice * item.quantity), 0);

    let cartHTML = '<div class="space-y-4 max-h-96 overflow-y-auto custom-scrollbar">';
    
    cartItems.forEach(item => {
        cartHTML += `
            <div class="flex items-center space-x-4 p-4 border rounded-lg">
                <img src="https://i.pinimg.com/1200x/30/e1/bf/30e1bff15b3775a3720d3061eed2515a.jpg" alt="${item.name}" class="w-16 h-16 object-cover rounded">
                <div class="flex-1">
                    <h4 class="font-medium text-gray-900">${item.name}</h4>
                    <div class="flex items-center space-x-2 mt-1">
                        <span class="text-sm text-gray-600">${item.material} ${item.materialSample}</span>
                        <img src="https://i.pinimg.com/736x/13/71/87/1371876be3ec817432f56676e1804891.jpg" alt="Material" class="w-6 h-6 rounded object-cover border">
                    </div>
                    <div class="flex items-center justify-between mt-2">
                        <span class="font-medium text-primary">$${item.discountPrice.toLocaleString()} x ${item.quantity}</span>
                        <span class="font-bold text-lg">$${(item.discountPrice * item.quantity).toLocaleString()}</span>
                    </div>
                </div>
                <button onclick="removeFromCart('${item.cartId}')" class="bg-red-500 text-white p-2 rounded hover:bg-red-600 transition-colors">
                    <svg class="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"></path>
                    </svg>
                </button>
            </div>
        `;
    });
    
    cartHTML += '</div>';
    
    cartHTML += `
        <div class="border-t pt-4">
            <div class="flex items-center justify-between mb-4">
                <span class="text-xl font-bold">Subtotal:</span>
                <span class="text-xl font-bold text-primary">$${subtotal.toLocaleString()}</span>
            </div>
            <div class="flex space-x-3">
                <button onclick="showCartPage()" class="flex-1 border border-gray-300 text-gray-700 py-2 px-4 rounded hover:bg-gray-100 transition-colors">
                    Ver Carrito
                </button>
                <button onclick="showCheckout()" class="flex-1 bg-primary hover:bg-primary-dark text-white py-2 px-4 rounded transition-colors">
                    Finalizar Compra
                </button>
            </div>
        </div>
    `;
    
    cartContent.innerHTML = cartHTML;
}

// Product functions
function filterByCategory(category, subcategory) {
    currentFilter = { category, subcategory };
    showPage('tienda');
    filterProducts();
}

function populateSidebarCategories() {
    const sidebarCategories = document.getElementById('sidebar-categories');
    if (!sidebarCategories) return;

    let categoriesHTML = `
        <button onclick="clearFilters()" class="w-full text-left p-2 rounded hover:bg-primary hover:text-white transition-colors ${!currentFilter.category ? 'bg-primary text-white' : 'text-gray-700'}">
            Todas las categorías
        </button>
    `;

    categories.forEach(category => {
        const isSelected = currentFilter.category === category.name;
        categoriesHTML += `
            <div>
                <button onclick="selectCategory('${category.name}')" class="w-full text-left p-2 rounded hover:bg-primary hover:text-white transition-colors ${isSelected ? 'bg-primary text-white' : 'text-gray-700'}">
                    ${category.name}
                </button>
                ${isSelected ? `
                    <div class="ml-4 mt-2 space-y-1">
                        ${category.subcategories.map(sub => `
                            <button onclick="selectSubcategory('${sub}')" class="w-full text-left p-1 rounded text-sm hover:bg-primary-light hover:text-white transition-colors ${currentFilter.subcategory === sub ? 'bg-primary-light text-white' : 'text-gray-600'}">
                                ${sub}
                            </button>
                        `).join('')}
                    </div>
                ` : ''}
            </div>
        `;
    });

    sidebarCategories.innerHTML = categoriesHTML;
}

function selectCategory(category) {
    currentFilter.category = category;
    currentFilter.subcategory = '';
    populateSidebarCategories();
    filterProducts();
}

function selectSubcategory(subcategory) {
    currentFilter.subcategory = subcategory;
    populateSidebarCategories();
    filterProducts();
}

function clearFilters() {
    currentFilter = { category: '', subcategory: '' };
    document.getElementById('search-input').value = '';
    populateSidebarCategories();
    filterProducts();
}

function filterProducts() {
    const searchTerm = document.getElementById('search-input')?.value.toLowerCase() || '';
    
    filteredProducts = products.filter(product => {
        const matchesSearch = !searchTerm || 
            product.name.toLowerCase().includes(searchTerm) ||
            product.description.toLowerCase().includes(searchTerm);
        
        const matchesCategory = !currentFilter.category || product.category === currentFilter.category;
        const matchesSubcategory = !currentFilter.subcategory || product.subcategory === currentFilter.subcategory;
        
        return matchesSearch && matchesCategory && matchesSubcategory;
    });

    sortProducts();
    renderProducts();
}

function sortProducts() {
    const sortBy = document.getElementById('sort-select')?.value || 'default';
    
    switch (sortBy) {
        case 'price-desc':
            filteredProducts.sort((a, b) => b.discountPrice - a.discountPrice);
            break;
        case 'price-asc':
            filteredProducts.sort((a, b) => a.discountPrice - b.discountPrice);
            break;
        default:
            // Keep original order
            break;
    }
    
    renderProducts();
}

function renderProducts() {
    const productsGrid = document.getElementById('products-grid');
    const resultsCount = document.getElementById('results-count');
    
    if (!productsGrid) return;

    const productsPerPage = 6;
    const currentPageNum = 1; // Simplified pagination for static demo
    const startIndex = (currentPageNum - 1) * productsPerPage;
    const endIndex = startIndex + productsPerPage;
    const currentProducts = filteredProducts.slice(startIndex, endIndex);

    // Update results count
    if (resultsCount) {
        resultsCount.textContent = `Mostrando ${startIndex + 1} - ${Math.min(endIndex, filteredProducts.length)} de ${filteredProducts.length} resultados`;
    }

    // Render products
    let productsHTML = '';
    currentProducts.forEach(product => {
        productsHTML += createProductCard(product);
    });

    productsGrid.innerHTML = productsHTML;

    // Render pagination
    renderPagination();
}

function createProductCard(product) {
    return `
        <div class="product-card bg-white rounded-lg shadow-md overflow-hidden">
            <div class="relative overflow-hidden bg-gray-100">
                <div class="carousel-container">
                    <div class="carousel-track" id="carousel-${product.id}">
                        ${product.images.map((image, index) => `
                            <img src="${image}" alt="${product.name} - ${index + 1}" class="carousel-slide">
                        `).join('')}
                    </div>
                </div>
                
                ${product.images.length > 1 ? `
                    <button onclick="previousProductImage(${product.id})" class="absolute left-2 top-1/2 transform -translate-y-1/2 bg-black bg-opacity-50 text-white rounded-full w-8 h-8 flex items-center justify-center opacity-0 hover:opacity-100 transition-opacity">‹</button>
                    <button onclick="nextProductImage(${product.id})" class="absolute right-2 top-1/2 transform -translate-y-1/2 bg-black bg-opacity-50 text-white rounded-full w-8 h-8 flex items-center justify-center opacity-0 hover:opacity-100 transition-opacity">›</button>
                ` : ''}

                ${product.discount > 0 ? `
                    <div class="absolute top-2 left-2 bg-red-500 text-white px-2 py-1 rounded text-sm">-${product.discount}%</div>
                ` : ''}

                <button onclick="openProductModal(${product.id})" class="absolute top-2 right-2 bg-white bg-opacity-90 p-2 rounded hover:bg-opacity-100 transition-opacity">
                    <svg class="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"></path>
                    </svg>
                </button>
            </div>

            <div class="p-4">
                <a href="#" onclick="openProductDetail(${product.id})" class="block hover:text-primary transition-colors">
                    <h3 class="font-semibold text-lg mb-2">${product.name}</h3>
                </a>
                
                <div class="flex items-center space-x-2 mb-3">
                    ${product.discount > 0 ? `
                        <span class="text-gray-500 line-through text-sm">$${product.originalPrice.toLocaleString()}</span>
                        <span class="text-primary font-bold text-lg">$${product.discountPrice.toLocaleString()}</span>
                    ` : `
                        <span class="text-primary font-bold text-lg">$${product.originalPrice.toLocaleString()}</span>
                    `}
                </div>

                <button onclick="openProductModal(${product.id})" class="w-full bg-primary hover:bg-primary-dark text-white py-2 px-4 rounded transition-colors">
                    <svg class="h-4 w-4 inline mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 3h2l.4 2M7 13h10l4-8H5.4m0 0L7 13m0 0l-1.68 8.32A2 2 0 0013.32 23h1.36a2 2 0 001.95-1.68L18 13M7 13v6a2 2 0 002 2h6a2 2 0 002-2v-6"></path>
                    </svg>
                    Ver Detalles
                </button>
            </div>
        </div>
    `;
}

function renderPagination() {
    const pagination = document.getElementById('pagination');
    if (!pagination) return;

    const productsPerPage = 6;
    const totalPages = Math.ceil(filteredProducts.length / productsPerPage);
    
    if (totalPages <= 1) {
        pagination.innerHTML = '';
        return;
    }

    let paginationHTML = '';
    for (let i = 1; i <= totalPages; i++) {
        paginationHTML += `
            <button onclick="goToPage(${i})" class="w-10 h-10 rounded-full ${i === 1 ? 'bg-primary text-white' : 'border border-gray-300 text-gray-700 hover:bg-primary hover:text-white'} transition-colors">
                ${i}
            </button>
        `;
    }
    
    pagination.innerHTML = paginationHTML;
}

function goToPage(page) {
    // Simple implementation for demo - in real app would handle pagination properly
    renderProducts();
}

// Product modal functions
function openProductModal(productId) {
    const product = products.find(p => p.id === productId);
    if (!product) return;

    selectedProduct = product;
    currentProductImageIndex = 0;

    document.getElementById('modal-title').textContent = product.name;
    document.getElementById('modal-description').textContent = product.description;
    
    // Populate pricing
    const pricingEl = document.getElementById('modal-pricing');
    pricingEl.innerHTML = product.discount > 0 ? `
        <div class="flex items-center space-x-3">
            <span class="text-gray-500 line-through text-lg">$${product.originalPrice.toLocaleString()}</span>
            <span class="text-3xl font-bold text-primary">$${product.discountPrice.toLocaleString()}</span>
        </div>
    ` : `
        <span class="text-3xl font-bold text-primary">$${product.originalPrice.toLocaleString()}</span>
    `;

    // Populate carousel
    const carousel = document.getElementById('modal-carousel');
    carousel.innerHTML = product.images.map(image => `
        <img src="${image}" alt="${product.name}" class="w-full h-80 object-cover flex-shrink-0">
    `).join('');

    // Show/hide discount badge
    const discountBadge = document.getElementById('modal-discount');
    if (product.discount > 0) {
        discountBadge.textContent = `-${product.discount}%`;
        discountBadge.classList.remove('hidden');
    } else {
        discountBadge.classList.add('hidden');
    }

    // Show thumbnails if multiple images
    const thumbnails = document.getElementById('modal-thumbnails');
    if (product.images.length > 1) {
        thumbnails.innerHTML = product.images.map((image, index) => `
            <button onclick="setModalImageIndex(${index})" class="flex-shrink-0 w-16 h-16 rounded overflow-hidden border-2 ${index === 0 ? 'border-primary' : 'border-gray-200'} transition-colors">
                <img src="${image}" alt="Thumbnail ${index + 1}" class="w-full h-full object-cover">
            </button>
        `).join('');
    } else {
        thumbnails.innerHTML = '';
    }

    document.getElementById('product-modal').classList.remove('hidden');
}

function closeProductModal() {
    document.getElementById('product-modal').classList.add('hidden');
    selectedProduct = null;
    currentProductImageIndex = 0;
}

function nextModalImage() {
    if (!selectedProduct) return;
    currentProductImageIndex = (currentProductImageIndex + 1) % selectedProduct.images.length;
    updateModalCarousel();
}

function previousModalImage() {
    if (!selectedProduct) return;
    currentProductImageIndex = currentProductImageIndex === 0 ? selectedProduct.images.length - 1 : currentProductImageIndex - 1;
    updateModalCarousel();
}

function setModalImageIndex(index) {
    currentProductImageIndex = index;
    updateModalCarousel();
}

function updateModalCarousel() {
    const carousel = document.getElementById('modal-carousel');
    carousel.style.transform = `translateX(-${currentProductImageIndex * 100}%)`;
    
    // Update thumbnails
    const thumbnails = document.querySelectorAll('#modal-thumbnails button');
    thumbnails.forEach((thumb, index) => {
        if (index === currentProductImageIndex) {
            thumb.querySelector('img').style.borderColor = '#913797';
        } else {
            thumb.querySelector('img').style.borderColor = '#d1d5db';
        }
    });
}

function increaseQuantity() {
    const quantityInput = document.getElementById('modal-quantity');
    quantityInput.value = parseInt(quantityInput.value) + 1;
}

function decreaseQuantity() {
    const quantityInput = document.getElementById('modal-quantity');
    const currentValue = parseInt(quantityInput.value);
    if (currentValue > 1) {
        quantityInput.value = currentValue - 1;
    }
}

function addToCartFromModal() {
    if (!selectedProduct) return;
    
    const quantity = parseInt(document.getElementById('modal-quantity').value);
    addToCart(selectedProduct, quantity);
    closeProductModal();
}

// Product detail functions
function openProductDetail(productId) {
    const product = products.find(p => p.id === productId);
    if (!product) return;

    selectedProduct = product;
    currentDetailImageIndex = 0;

    document.getElementById('detail-modal-title').textContent = product.name;
    document.getElementById('detail-title').textContent = product.name;
    document.getElementById('detail-description').textContent = product.description;
    document.getElementById('detail-technical').textContent = product.technicalDescription;
    
    // Populate pricing
    const pricingEl = document.getElementById('detail-pricing');
    pricingEl.innerHTML = product.discount > 0 ? `
        <div class="flex items-center space-x-3">
            <span class="text-gray-500 line-through text-lg">$${product.originalPrice.toLocaleString()}</span>
            <span class="text-3xl font-bold text-primary">$${product.discountPrice.toLocaleString()}</span>
        </div>
    ` : `
        <span class="text-3xl font-bold text-primary">$${product.originalPrice.toLocaleString()}</span>
    `;

    // Populate carousel
    const carousel = document.getElementById('detail-carousel');
    carousel.innerHTML = product.images.map(image => `
        <img src="${image}" alt="${product.name}" class="w-full h-80 object-cover flex-shrink-0">
    `).join('');

    // Show thumbnails
    const thumbnails = document.getElementById('detail-thumbnails');
    thumbnails.innerHTML = product.images.map((image, index) => `
        <button onclick="setDetailImageIndex(${index})" class="flex-shrink-0 w-16 h-16 rounded overflow-hidden border-2 ${index === 0 ? 'border-primary' : 'border-gray-200'} transition-colors">
            <img src="${image}" alt="Thumbnail ${index + 1}" class="w-full h-full object-cover">
        </button>
    `).join('');

    document.getElementById('product-detail-modal').classList.remove('hidden');
}

function closeProductDetail() {
    document.getElementById('product-detail-modal').classList.add('hidden');
    selectedProduct = null;
    currentDetailImageIndex = 0;
}

function nextDetailImage() {
    if (!selectedProduct) return;
    currentDetailImageIndex = (currentDetailImageIndex + 1) % selectedProduct.images.length;
    updateDetailCarousel();
}

function previousDetailImage() {
    if (!selectedProduct) return;
    currentDetailImageIndex = currentDetailImageIndex === 0 ? selectedProduct.images.length - 1 : currentDetailImageIndex - 1;
    updateDetailCarousel();
}

function setDetailImageIndex(index) {
    currentDetailImageIndex = index;
    updateDetailCarousel();
}

function updateDetailCarousel() {
    const carousel = document.getElementById('detail-carousel');
    carousel.style.transform = `translateX(-${currentDetailImageIndex * 100}%)`;
    
    // Update thumbnails
    const thumbnails = document.querySelectorAll('#detail-thumbnails button');
    thumbnails.forEach((thumb, index) => {
        const img = thumb.querySelector('img');
        if (index === currentDetailImageIndex) {
            thumb.classList.remove('border-gray-200');
            thumb.classList.add('border-primary');
        } else {
            thumb.classList.remove('border-primary');
            thumb.classList.add('border-gray-200');
        }
    });
}

function selectMaterialSample(button, color) {
    // Remove active class from all samples
    document.querySelectorAll('.material-sample').forEach(sample => {
        sample.classList.remove('active');
        sample.querySelector('img').classList.remove('border-primary');
        sample.querySelector('img').classList.add('border-gray-300');
    });
    
    // Add active class to selected sample
    button.classList.add('active');
    button.querySelector('img').classList.remove('border-gray-300');
    button.querySelector('img').classList.add('border-primary');
}

function increaseDetailQuantity() {
    const quantityInput = document.getElementById('detail-quantity');
    quantityInput.value = parseInt(quantityInput.value) + 1;
}

function decreaseDetailQuantity() {
    const quantityInput = document.getElementById('detail-quantity');
    const currentValue = parseInt(quantityInput.value);
    if (currentValue > 1) {
        quantityInput.value = currentValue - 1;
    }
}

function addToCartFromDetail() {
    if (!selectedProduct) return;
    
    const quantity = parseInt(document.getElementById('detail-quantity').value);
    const material = document.getElementById('material-select').value;
    const selectedSample = document.querySelector('.material-sample.active');
    const materialSample = selectedSample ? selectedSample.dataset.color : 'rojo';
    
    addToCart(selectedProduct, quantity, material, materialSample);
    closeProductDetail();
}

// Cart page functions
function showCartPage() {
    closeCart();
    const cartItems = getCartItems();
    const cartPageContent = document.getElementById('cart-page-content');
    
    if (cartItems.length === 0) {
        cartPageContent.innerHTML = `
            <div class="text-center py-8">
                <p class="text-gray-500 mb-4">Tu carrito está vacío</p>
                <button onclick="closeCartPage()" class="border border-gray-300 text-gray-700 px-4 py-2 rounded hover:bg-gray-100 transition-colors">
                    Continuar Comprando
                </button>
            </div>
        `;
    } else {
        let cartHTML = '<div class="space-y-4 mb-6">';
        
        cartItems.forEach(item => {
            cartHTML += `
                <div class="flex items-center space-x-4 p-4 border rounded-lg">
                    <img src="https://i.pinimg.com/1200x/30/e1/bf/30e1bff15b3775a3720d3061eed2515a.jpg" alt="${item.name}" class="w-20 h-20 object-cover rounded">
                    <div class="flex-1">
                        <h4 class="font-medium text-gray-900">${item.name}</h4>
                        <div class="flex items-center space-x-2 mt-1">
                            <span class="text-sm text-gray-600">${item.material} ${item.materialSample}</span>
                            <img src="https://i.pinimg.com/736x/13/71/87/1371876be3ec817432f56676e1804891.jpg" alt="Material" class="w-6 h-6 rounded object-cover border">
                        </div>
                        <div class="flex items-center justify-between mt-2">
                            <span class="font-medium text-primary">$${item.discountPrice.toLocaleString()}</span>
                            <div class="flex items-center space-x-2">
                                <input type="number" value="${item.quantity}" min="1" onchange="updateCartQuantity('${item.cartId}', this.value)" class="w-16 text-center border border-gray-300 rounded px-2 py-1">
                                <button onclick="removeFromCart('${item.cartId}')" class="bg-red-500 text-white p-2 rounded hover:bg-red-600 transition-colors">
                                    <svg class="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"></path>
                                    </svg>
                                </button>
                            </div>
                        </div>
                    </div>
                </div>
            `;
        });
        
        cartHTML += '</div>';
        
        const subtotal = cartItems.reduce((total, item) => total + (item.discountPrice * item.quantity), 0);
        cartHTML += `
            <div class="border-t pt-4">
                <div class="text-right space-y-2">
                    <div class="flex justify-between text-lg">
                        <span>Subtotal:</span>
                        <span class="font-bold">$${subtotal.toLocaleString()}</span>
                    </div>
                    <div class="flex justify-between text-xl">
                        <span class="font-bold">Total:</span>
                        <span class="font-bold text-primary">$${subtotal.toLocaleString()}</span>
                    </div>
                </div>
                <button onclick="updateCart()" class="w-full mt-4 border border-primary text-primary py-2 px-4 rounded hover:bg-primary hover:text-white transition-colors">
                    Actualizar carrito
                </button>
            </div>
        `;
        
        cartPageContent.innerHTML = cartHTML;
    }
    
    document.getElementById('cart-page-modal').classList.remove('hidden');
}

function closeCartPage() {
    document.getElementById('cart-page-modal').classList.add('hidden');
}

function updateCart() {
    showNotification('Carrito actualizado');
}

// Product carousel functions
function nextProductImage(productId) {
    const carousel = document.getElementById(`carousel-${productId}`);
    const product = products.find(p => p.id === productId);
    if (!product || !carousel) return;

    const currentIndex = parseInt(carousel.dataset.currentIndex || '0');
    const nextIndex = (currentIndex + 1) % product.images.length;
    
    carousel.style.transform = `translateX(-${nextIndex * 100}%)`;
    carousel.dataset.currentIndex = nextIndex;
}

function previousProductImage(productId) {
    const carousel = document.getElementById(`carousel-${productId}`);
    const product = products.find(p => p.id === productId);
    if (!product || !carousel) return;

    const currentIndex = parseInt(carousel.dataset.currentIndex || '0');
    const prevIndex = currentIndex === 0 ? product.images.length - 1 : currentIndex - 1;
    
    carousel.style.transform = `translateX(-${prevIndex * 100}%)`;
    carousel.dataset.currentIndex = prevIndex;
}

// Utility functions
function showNotification(message) {
    // Simple notification - could be enhanced with toast library
    const notification = document.createElement('div');
    notification.className = 'fixed top-4 right-4 bg-green-500 text-white px-6 py-3 rounded-lg shadow-lg z-50';
    notification.textContent = message;
    document.body.appendChild(notification);

    setTimeout(() => {
        notification.remove();
    }, 3000);
}

function showCheckout() {
    closeCart();
    closeCartPage();
    showNotification('Redirigiendo a checkout...');
    // In a real app, this would redirect to checkout page
}

// Initialize carousel indices
document.addEventListener('DOMContentLoaded', function() {
    // Initialize all carousels with index 0
    products.forEach(product => {
        setTimeout(() => {
            const carousel = document.getElementById(`carousel-${product.id}`);
            if (carousel) {
                carousel.dataset.currentIndex = '0';
            }
        }, 100);
    });
});