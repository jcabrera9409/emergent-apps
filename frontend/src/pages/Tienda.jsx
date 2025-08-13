import React, { useState, useEffect } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Search } from 'lucide-react';
import { Input } from '../components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '../components/ui/select';
import { Button } from '../components/ui/button';
import Banner from '../components/Banner';
import ProductCard from '../components/ProductCard';
import { categories, products } from '../data/mockData';

const Tienda = () => {
  const [searchParams] = useSearchParams();
  const [searchTerm, setSearchTerm] = useState('');
  const [sortBy, setSortBy] = useState('default');
  const [selectedCategory, setSelectedCategory] = useState('');
  const [selectedSubcategory, setSelectedSubcategory] = useState('');
  const [filteredProducts, setFilteredProducts] = useState(products);
  const [currentPage, setCurrentPage] = useState(1);
  const productsPerPage = 6;

  useEffect(() => {
    const categoryParam = searchParams.get('category');
    const subcategoryParam = searchParams.get('subcategory');
    
    if (categoryParam) setSelectedCategory(categoryParam);
    if (subcategoryParam) setSelectedSubcategory(subcategoryParam);
  }, [searchParams]);

  useEffect(() => {
    let filtered = [...products];

    // Filter by search term
    if (searchTerm) {
      filtered = filtered.filter(product =>
        product.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
        product.description.toLowerCase().includes(searchTerm.toLowerCase())
      );
    }

    // Filter by category
    if (selectedCategory) {
      const category = categories.find(cat => cat.id.toString() === selectedCategory);
      if (category) {
        filtered = filtered.filter(product => product.category === category.name);
      }
    }

    // Filter by subcategory
    if (selectedSubcategory) {
      const subcategory = categories
        .flatMap(cat => cat.subcategories)
        .find(sub => sub.id.toString() === selectedSubcategory);
      if (subcategory) {
        filtered = filtered.filter(product => product.subcategory === subcategory.name);
      }
    }

    // Sort products
    switch (sortBy) {
      case 'price-desc':
        filtered.sort((a, b) => b.discountPrice - a.discountPrice);
        break;
      case 'price-asc':
        filtered.sort((a, b) => a.discountPrice - b.discountPrice);
        break;
      default:
        // Keep original order
        break;
    }

    setFilteredProducts(filtered);
    setCurrentPage(1);
  }, [searchTerm, selectedCategory, selectedSubcategory, sortBy]);

  // Pagination
  const totalPages = Math.ceil(filteredProducts.length / productsPerPage);
  const startIndex = (currentPage - 1) * productsPerPage;
  const endIndex = startIndex + productsPerPage;
  const currentProducts = filteredProducts.slice(startIndex, endIndex);

  const renderPagination = () => {
    const pages = [];
    for (let i = 1; i <= totalPages; i++) {
      pages.push(
        <Button
          key={i}
          variant={currentPage === i ? "default" : "outline"}
          size="sm"
          onClick={() => setCurrentPage(i)}
          className={`w-10 h-10 rounded-full ${
            currentPage === i ? 'bg-primary text-white' : 'hover:bg-primary hover:text-white'
          }`}
        >
          {i}
        </Button>
      );
    }
    return pages;
  };

  return (
    <div className="min-h-screen bg-gray-50">
      <Banner 
        title="Tienda"
        subtitle="Descubre nuestra colección completa de muebles"
      />
      
      <div className="container mx-auto px-4 py-8">
        <div className="grid lg:grid-cols-4 gap-8">
          {/* Sidebar Filters */}
          <div className="lg:col-span-1">
            <div className="bg-white rounded-lg shadow-sm p-6 sticky top-24">
              {/* Search */}
              <div className="mb-6">
                <label className="block text-sm font-medium text-gray-700 mb-2">
                  Buscar
                </label>
                <div className="relative">
                  <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 h-4 w-4" />
                  <Input
                    type="text"
                    placeholder="Buscar productos..."
                    value={searchTerm}
                    onChange={(e) => setSearchTerm(e.target.value)}
                    className="pl-10"
                  />
                </div>
              </div>

              {/* Categories Tree */}
              <div>
                <h3 className="font-medium text-gray-900 mb-4">Categorías</h3>
                <div className="space-y-2">
                  <Button
                    variant={!selectedCategory ? "default" : "ghost"}
                    className="w-full justify-start text-left"
                    onClick={() => {
                      setSelectedCategory('');
                      setSelectedSubcategory('');
                    }}
                  >
                    Todas las categorías
                  </Button>
                  
                  {categories.map((category) => (
                    <div key={category.id}>
                      <Button
                        variant={selectedCategory === category.id.toString() ? "default" : "ghost"}
                        className="w-full justify-start text-left"
                        onClick={() => {
                          setSelectedCategory(category.id.toString());
                          setSelectedSubcategory('');
                        }}
                      >
                        {category.name}
                      </Button>
                      
                      {selectedCategory === category.id.toString() && (
                        <div className="ml-4 mt-2 space-y-1">
                          {category.subcategories.map((subcategory) => (
                            <Button
                              key={subcategory.id}
                              variant={selectedSubcategory === subcategory.id.toString() ? "default" : "ghost"}
                              size="sm"
                              className="w-full justify-start text-left text-sm"
                              onClick={() => setSelectedSubcategory(subcategory.id.toString())}
                            >
                              {subcategory.name}
                            </Button>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>

          {/* Products Grid */}
          <div className="lg:col-span-3">
            {/* Products Header */}
            <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center mb-6 bg-white rounded-lg shadow-sm p-4">
              <p className="text-gray-600 mb-4 sm:mb-0">
                Mostrando {startIndex + 1} - {Math.min(endIndex, filteredProducts.length)} de {filteredProducts.length} resultados
              </p>
              
              <Select value={sortBy} onValueChange={setSortBy}>
                <SelectTrigger className="w-64">
                  <SelectValue placeholder="Ordenar por" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="default">Orden Por Defecto</SelectItem>
                  <SelectItem value="price-desc">Ordenar de Mayor a Menor Precio</SelectItem>
                  <SelectItem value="price-asc">Ordenar de Menor a Mayor Precio</SelectItem>
                </SelectContent>
              </Select>
            </div>

            {/* Products Grid */}
            {currentProducts.length > 0 ? (
              <>
                <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-6 mb-8">
                  {currentProducts.map((product) => (
                    <ProductCard key={product.id} product={product} />
                  ))}
                </div>

                {/* Pagination */}
                {totalPages > 1 && (
                  <div className="flex justify-center space-x-2">
                    {renderPagination()}
                  </div>
                )}
              </>
            ) : (
              <div className="text-center py-12 bg-white rounded-lg shadow-sm">
                <p className="text-gray-500 text-lg">No se encontraron productos</p>
                <Button 
                  variant="outline" 
                  onClick={() => {
                    setSearchTerm('');
                    setSelectedCategory('');
                    setSelectedSubcategory('');
                  }}
                  className="mt-4"
                >
                  Limpiar filtros
                </Button>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

export default Tienda;