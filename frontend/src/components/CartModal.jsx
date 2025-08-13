import React, { useState, useEffect } from 'react';
import { X, Trash2 } from 'lucide-react';
import { Button } from './ui/button';
import { Badge } from './ui/badge';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from './ui/dialog';
import { Link } from 'react-router-dom';
import { getCartItems, removeFromCart, getCartTotal } from '../data/mockData';

const CartModal = ({ isOpen, onClose }) => {
  const [cartItems, setCartItems] = useState([]);

  useEffect(() => {
    if (isOpen) {
      setCartItems(getCartItems());
    }
  }, [isOpen]);

  const handleRemoveItem = (cartId) => {
    const updatedItems = removeFromCart(cartId);
    setCartItems(updatedItems);
    
    // Dispatch custom event to update cart count
    window.dispatchEvent(new CustomEvent('cartUpdated'));
  };

  const subtotal = getCartTotal();

  return (
    <Dialog open={isOpen} onOpenChange={onClose}>
      <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="text-2xl font-bold text-primary">
            Carrito de Compras
          </DialogTitle>
        </DialogHeader>

        {cartItems.length === 0 ? (
          <div className="text-center py-8">
            <p className="text-gray-500 mb-4">Tu carrito está vacío</p>
            <Button onClick={onClose} variant="outline">
              Continuar Comprando
            </Button>
          </div>
        ) : (
          <div className="space-y-4">
            {/* Cart Items */}
            <div className="space-y-4 max-h-96 overflow-y-auto">
              {cartItems.map((item) => (
                <div key={item.cartId} className="flex items-center space-x-4 p-4 border rounded-lg">
                  {/* Product Image */}
                  <img
                    src="https://i.pinimg.com/1200x/30/e1/bf/30e1bff15b3775a3720d3061eed2515a.jpg"
                    alt={item.name}
                    className="w-16 h-16 object-cover rounded"
                  />
                  
                  {/* Product Details */}
                  <div className="flex-1">
                    <h4 className="font-medium text-gray-900">{item.name}</h4>
                    <div className="flex items-center space-x-2 mt-1">
                      <span className="text-sm text-gray-600">
                        {item.selectedMaterial?.name || 'Tapiz Babilonia'} Rojo
                      </span>
                      <img 
                        src="https://i.pinimg.com/736x/13/71/87/1371876be3ec817432f56676e1804891.jpg"
                        alt="Material"
                        className="w-6 h-6 rounded object-cover border"
                      />
                    </div>
                    <div className="flex items-center justify-between mt-2">
                      <span className="font-medium text-primary">
                        ${item.discountPrice.toLocaleString()} x {item.quantity}
                      </span>
                      <span className="font-bold text-lg">
                        ${(item.discountPrice * item.quantity).toLocaleString()}
                      </span>
                    </div>
                  </div>

                  {/* Remove Button */}
                  <Button
                    variant="destructive"
                    size="sm"
                    onClick={() => handleRemoveItem(item.cartId)}
                  >
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </div>
              ))}
            </div>

            {/* Total */}
            <div className="border-t pt-4">
              <div className="flex items-center justify-between mb-4">
                <span className="text-xl font-bold">Subtotal:</span>
                <span className="text-xl font-bold text-primary">
                  ${subtotal.toLocaleString()}
                </span>
              </div>

              {/* Action Buttons */}
              <div className="flex space-x-3">
                <Button 
                  variant="outline" 
                  className="flex-1"
                  asChild
                >
                  <Link to="/carrito" onClick={onClose}>
                    Ver Carrito
                  </Link>
                </Button>
                <Button 
                  className="flex-1 bg-primary hover:bg-primary-dark"
                  asChild
                >
                  <Link to="/checkout" onClick={onClose}>
                    Finalizar Compra
                  </Link>
                </Button>
              </div>
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
};

export default CartModal;