import React from 'react';
import { Home, ChevronRight } from 'lucide-react';

const Banner = ({ title, subtitle, backgroundImage }) => {
  const defaultImage = "https://images.unsplash.com/photo-1643902917449-98c7ef8c9685?crop=entropy&cs=srgb&fm=jpg&ixid=M3w3NTY2NzR8MHwxfHNlYXJjaHwxfHxzaG93cm9vbXxlbnwwfHx8fDE3NTUwNTQyODl8MA&ixlib=rb-4.1.0&q=85";
  
  return (
    <div 
      className="relative w-full h-[300px] bg-cover bg-center bg-no-repeat"
      style={{ 
        backgroundImage: `linear-gradient(rgba(0,0,0,0.4), rgba(0,0,0,0.4)), url(${backgroundImage || defaultImage})` 
      }}
    >
      <div className="absolute inset-0 flex flex-col items-center justify-center text-white">
        <div className="text-center space-y-4">
          {/* Breadcrumb */}
          <div className="flex items-center space-x-2 text-sm">
            <Home className="h-4 w-4" />
            <span>Home</span>
            <ChevronRight className="h-3 w-3" />
            <span>Productos</span>
          </div>
          
          {/* Title */}
          <h1 className="text-4xl md:text-5xl font-bold">
            {title || "Banner Productos"}
          </h1>
          
          {/* Subtitle */}
          <p className="text-lg md:text-xl max-w-2xl">
            {subtitle || "Lo mejor de mueblería en nuestra tienda"}
          </p>
        </div>
      </div>
    </div>
  );
};

export default Banner;