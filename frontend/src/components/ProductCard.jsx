import React, { useState } from 'react';
import { Search, ShoppingCart } from 'lucide-react';
import { Button } from './ui/button';
import { Badge } from './ui/badge';
import { Card, CardContent } from './ui/card';
import { Link } from 'react-router-dom';
import ProductModal from './ProductModal';

const ProductCard = ({ product }) => {
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [currentImageIndex, setCurrentImageIndex] = useState(0);

  const nextImage = () => {
    setCurrentImageIndex((prev) => 
      prev === product.images.length - 1 ? 0 : prev + 1
    );
  };

  const prevImage = () => {
    setCurrentImageIndex((prev) => 
      prev === 0 ? product.images.length - 1 : prev - 1
    );
  };

  return (
    <>
      <Card className="group overflow-hidden hover:shadow-lg transition-all duration-300 hover:-translate-y-1">
        <CardContent className="p-0">
          {/* Product Image Carousel */}
          <div className="relative overflow-hidden bg-gray-100">
            <div 
              className="flex transition-transform duration-300 ease-in-out"
              style={{ transform: `translateX(-${currentImageIndex * 100}%)` }}
            >
              {product.images.map((image, index) => (
                <img
                  key={index}
                  src={image}
                  alt={`${product.name} - ${index + 1}`}
                  className="w-full h-64 object-cover flex-shrink-0"
                  loading="lazy"
                />
              ))}
            </div>
            
            {/* Carousel Controls */}
            {product.images.length > 1 && (
              <>
                <button
                  onClick={prevImage}
                  className="absolute left-2 top-1/2 transform -translate-y-1/2 bg-black/50 text-white rounded-full w-8 h-8 flex items-center justify-center opacity-0 group-hover:opacity-100 transition-opacity"
                >
                  ‹
                </button>
                <button
                  onClick={nextImage}
                  className="absolute right-2 top-1/2 transform -translate-y-1/2 bg-black/50 text-white rounded-full w-8 h-8 flex items-center justify-center opacity-0 group-hover:opacity-100 transition-opacity"
                >
                  ›
                </button>
              </>
            )}

            {/* Discount Badge */}
            {product.discount > 0 && (
              <Badge 
                variant="destructive" 
                className="absolute top-2 left-2 bg-red-500 hover:bg-red-600"
              >
                -{product.discount}%
              </Badge>
            )}

            {/* Search Icon */}
            <Button
              variant="secondary"
              size="sm"
              className="absolute top-2 right-2 opacity-0 group-hover:opacity-100 transition-opacity"
              onClick={() => setIsModalOpen(true)}
            >
              <Search className="h-4 w-4" />
            </Button>
          </div>

          {/* Product Info */}
          <div className="p-4">
            <Link 
              to={`/producto/${product.id}`}
              className="block hover:text-primary transition-colors"
            >
              <h3 className="font-semibold text-lg mb-2 line-clamp-2">
                {product.name}
              </h3>
            </Link>
            
            <div className="flex items-center space-x-2 mb-3">
              {product.discount > 0 ? (
                <>
                  <span className="text-gray-500 line-through text-sm">
                    ${product.originalPrice.toLocaleString()}
                  </span>
                  <span className="text-primary font-bold text-lg">
                    ${product.discountPrice.toLocaleString()}
                  </span>
                </>
              ) : (
                <span className="text-primary font-bold text-lg">
                  ${product.originalPrice.toLocaleString()}
                </span>
              )}
            </div>

            <Button 
              className="w-full bg-primary hover:bg-primary-dark transition-colors"
              onClick={() => setIsModalOpen(true)}
            >
              <ShoppingCart className="h-4 w-4 mr-2" />
              Ver Detalles
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Product Modal */}
      <ProductModal 
        product={product}
        isOpen={isModalOpen}
        onClose={() => setIsModalOpen(false)}
      />
    </>
  );
};

export default ProductCard;