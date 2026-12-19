import React, { useState, useEffect } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { Menu, X, ArrowDown } from 'lucide-react';

interface NavbarProps {
  transparent?: boolean;
}

const NAV_ITEMS = [
  { label: 'Dashboard', to: '/dashboard', matchPaths: ['/', '/dashboard', '/overview', '/experience'] },
  { label: 'Scanner', to: '/scanner', matchPaths: ['/scanner', '/investigate', '/message-analyzer', '/qr', '/email'] },
  { label: 'History', to: '/history', matchPaths: ['/history', '/reports', '/report'] },
  { label: 'Description', to: '/description', matchPaths: ['/description'] },
  { label: 'Contributors', to: '/contributors', matchPaths: ['/contributors'] },
];

export const Navbar: React.FC<NavbarProps> = ({ transparent = false }) => {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [scrolled, setScrolled] = useState(false);
  const location = useLocation();

  useEffect(() => {
    setMobileMenuOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    const onScroll = () => {
      setScrolled(window.scrollY > 36);
    };
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  const isItemActive = (matchPaths: string[]) => {
    return matchPaths.some((p) => {
      if (p === '/') return location.pathname === '/';
      return location.pathname === p || location.pathname.startsWith(`${p}/`);
    });
  };

  const scrollToCommandCenter = () => {
    setMobileMenuOpen(false);
    const el = document.getElementById('command-center');
    if (el) {
      el.scrollIntoView({ behavior: 'smooth' });
    }
  };

  const useGlassHeader = !transparent || scrolled;

  return (
    <header
      className={`fixed top-0 left-0 right-0 z-40 transition-colors duration-200 ${
        useGlassHeader
          ? 'bg-[#efece6]/90 backdrop-blur-md border-b border-[#dedad2]'
          : 'bg-transparent'
      }`}
    >
      <div className="w-full px-5 sm:px-8 py-3.5 sm:py-4 flex items-center justify-between lg:grid lg:grid-cols-[1fr_auto_1fr] gap-4">
        {/* Left: Threatix AI Logo */}
        <Link to="/dashboard" className="flex items-center gap-2.5 text-[#141416] shrink-0 lg:justify-self-start">
          <span
            className="text-[20px] sm:text-[24px] tracking-tight text-[#141416]"
            style={{ fontFamily: 'var(--font-heading)' }}
          >
            Threatix AI&#174;
          </span>
          <span
            className="text-[23px] sm:text-[27px] text-[#141416] select-none leading-none"
            style={{ letterSpacing: '-0.02em' }}
            aria-hidden="true"
          >
            &#10035;&#xFE0E;
          </span>
        </Link>

        {/* Center: Pill-Style 5-Button Navigation Container (Image 1) */}
        <nav
          aria-label="Primary navigation"
          className="hidden lg:flex items-center gap-2 px-3 py-2 rounded-2xl bg-[#1c1a17]/45 backdrop-blur-md border border-white/15 shadow-sm"
        >
          {NAV_ITEMS.map((item) => {
            const active = isItemActive(item.matchPaths);
            return (
              <Link
                key={item.to}
                to={item.to}
                className={`px-4 py-1.5 rounded-xl text-[13px] transition-all duration-150 whitespace-nowrap ${
                  active
                    ? 'bg-white text-[#141416] font-bold shadow-md ring-2 ring-[#ff5500]'
                    : 'bg-[#efece6]/90 text-[#141416] font-medium hover:bg-white'
                }`}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>

        {/* Right: Command Center Quick-Scroll Pill (Hero/Dashboard) + Mobile Menu Toggle */}
        <div className="flex items-center gap-2.5 sm:gap-3 shrink-0 lg:justify-self-end">
          {transparent && (
            <div className="p-1.5 sm:p-2 rounded-2xl bg-[#1c1a17]/45 backdrop-blur-md border border-white/15 shadow-sm">
              <button
                type="button"
                onClick={scrollToCommandCenter}
                className="inline-flex items-center gap-1.5 px-3 sm:px-4 py-1.5 rounded-xl text-[12px] sm:text-[13px] font-medium bg-[#efece6]/90 text-[#141416] hover:bg-white transition-all duration-150 whitespace-nowrap cursor-pointer"
              >
                <span>Command Center</span>
                <ArrowDown size={13} className="hidden sm:inline-block text-[#ff5500]" aria-hidden="true" />
              </button>
            </div>
          )}
          <button
            type="button"
            onClick={() => setMobileMenuOpen((prev) => !prev)}
            className="lg:hidden p-2 rounded-xl bg-white/90 border border-[#dedad2] text-[#141416] shadow-xs cursor-pointer"
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileMenuOpen}
          >
            {mobileMenuOpen ? <X size={20} /> : <Menu size={20} />}
          </button>
        </div>
      </div>

      {/* Mobile Navigation Overlay */}
      {mobileMenuOpen && (
        <div className="lg:hidden border-t border-[#dedad2] bg-[#efece6]/95 backdrop-blur-md px-5 py-4 space-y-2 shadow-lg">
          <div className="flex flex-col gap-2">
            {NAV_ITEMS.map((item) => {
              const active = isItemActive(item.matchPaths);
              return (
                <Link
                  key={item.to}
                  to={item.to}
                  className={`px-4 py-2.5 rounded-xl text-sm transition-all ${
                    active
                      ? 'bg-[#141416] text-white font-bold'
                      : 'bg-white text-[#141416] border border-[#dedad2] font-medium'
                  }`}
                >
                  {item.label}
                </Link>
              );
            })}
          </div>
        </div>
      )}
    </header>
  );
};
