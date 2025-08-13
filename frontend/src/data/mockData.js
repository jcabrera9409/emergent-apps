// Mock data para la tienda virtual de muebles

export const categories = [
  {
    id: 1,
    name: "Sala",
    subcategories: [
      { id: 11, name: "Sofás", parentId: 1 },
      { id: 12, name: "Mesas de Centro", parentId: 1 },
      { id: 13, name: "Estantes", parentId: 1 },
      { id: 14, name: "Sillones", parentId: 1 }
    ]
  },
  {
    id: 2,
    name: "Comedor", 
    subcategories: [
      { id: 21, name: "Mesas", parentId: 2 },
      { id: 22, name: "Sillas", parentId: 2 },
      { id: 23, name: "Vitrinas", parentId: 2 },
      { id: 24, name: "Aparadores", parentId: 2 }
    ]
  },
  {
    id: 3,
    name: "Dormitorio",
    subcategories: [
      { id: 31, name: "Camas", parentId: 3 },
      { id: 32, name: "Closets", parentId: 3 },
      { id: 33, name: "Mesas de Noche", parentId: 3 }
    ]
  }
];

export const materials = [
  {
    id: 1,
    name: "Tapiz Babilonia",
    image: "https://i.pinimg.com/736x/13/71/87/1371876be3ec817432f56676e1804891.jpg",
    samples: [
      { id: 11, name: "Rojo", color: "#8B0000", image: "https://i.pinimg.com/736x/13/71/87/1371876be3ec817432f56676e1804891.jpg" },
      { id: 12, name: "Trigo", color: "#F5DEB3", image: "https://i.pinimg.com/736x/13/71/87/1371876be3ec817432f56676e1804891.jpg" },
      { id: 13, name: "Celeste", color: "#87CEEB", image: "https://i.pinimg.com/736x/13/71/87/1371876be3ec817432f56676e1804891.jpg" }
    ]
  },
  {
    id: 2,
    name: "Cuero Premium",
    image: "https://i.pinimg.com/736x/13/71/87/1371876be3ec817432f56676e1804891.jpg",
    samples: [
      { id: 21, name: "Negro", color: "#000000", image: "https://i.pinimg.com/736x/13/71/87/1371876be3ec817432f56676e1804891.jpg" },
      { id: 22, name: "Marrón", color: "#8B4513", image: "https://i.pinimg.com/736x/13/71/87/1371876be3ec817432f56676e1804891.jpg" }
    ]
  }
];

export const products = [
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
    materials: [1, 2],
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
    materials: [1],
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
    materials: [1, 2],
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
    materials: [2],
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
    materials: [2],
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
    materials: [1],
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
    materials: [1],
    stock: 10
  }
];

export const cartItems = JSON.parse(localStorage.getItem('cartItems') || '[]');

export const saveCartToStorage = (items) => {
  localStorage.setItem('cartItems', JSON.stringify(items));
};

export const addToCart = (product, quantity = 1, selectedMaterial = null) => {
  const existingItems = JSON.parse(localStorage.getItem('cartItems') || '[]');
  const existingItemIndex = existingItems.findIndex(item => 
    item.id === product.id && 
    item.selectedMaterial?.id === selectedMaterial?.id
  );

  if (existingItemIndex !== -1) {
    existingItems[existingItemIndex].quantity += quantity;
  } else {
    existingItems.push({
      ...product,
      quantity,
      selectedMaterial: selectedMaterial || materials[0],
      cartId: Date.now() + Math.random()
    });
  }

  saveCartToStorage(existingItems);
  return existingItems;
};

export const removeFromCart = (cartId) => {
  const existingItems = JSON.parse(localStorage.getItem('cartItems') || '[]');
  const updatedItems = existingItems.filter(item => item.cartId !== cartId);
  saveCartToStorage(updatedItems);
  return updatedItems;
};

export const updateCartQuantity = (cartId, quantity) => {
  const existingItems = JSON.parse(localStorage.getItem('cartItems') || '[]');
  const itemIndex = existingItems.findIndex(item => item.cartId === cartId);
  
  if (itemIndex !== -1) {
    if (quantity > 0) {
      existingItems[itemIndex].quantity = quantity;
    } else {
      existingItems.splice(itemIndex, 1);
    }
  }
  
  saveCartToStorage(existingItems);
  return existingItems;
};

export const getCartItems = () => {
  return JSON.parse(localStorage.getItem('cartItems') || '[]');
};

export const getCartTotal = () => {
  const items = getCartItems();
  return items.reduce((total, item) => total + (item.discountPrice * item.quantity), 0);
};

export const getCartItemsCount = () => {
  const items = getCartItems();
  return items.reduce((total, item) => total + item.quantity, 0);
};