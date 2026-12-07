'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useEffect, useId, useRef, useState } from 'react';

const NAV_ITEMS = [
  { href: '/', label: 'Overview' },
  { href: '/register', label: 'Create account' },
  { href: '/signin', label: 'Sign in' },
  { href: '/account', label: 'Account' },
] as const;

export function SiteHeader() {
  const pathname = usePathname();
  const menuId = useId();
  const headerRef = useRef<HTMLElement>(null);
  const innerRef = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLUListElement>(null);
  const [isWide, setIsWide] = useState(false);

  useEffect(() => {
    const header = headerRef.current;
    const inner = innerRef.current;
    const menu = menuRef.current;
    if (!header || !inner || !menu) {
      return;
    }

    let lastWide = false;

    const measure = () => {
      const wasOpen = menu.matches(':popover-open');
      header.classList.add('is-measuring');
      header.classList.add('is-wide');
      menu.removeAttribute('popover');

      const fits = inner.scrollWidth <= inner.clientWidth + 1;
      lastWide = fits;
      setIsWide(fits);

      if (!fits) {
        header.classList.remove('is-wide');
        menu.setAttribute('popover', 'auto');
        if (wasOpen && typeof menu.showPopover === 'function') {
          try {
            menu.showPopover();
          } catch {
            // Ignore if popover cannot be re-opened during resize.
          }
        }
      }

      requestAnimationFrame(() => {
        header.classList.remove('is-measuring');
      });
    };

    measure();

    let lastHeaderWidth = header.clientWidth;
    const observer = new ResizeObserver(() => {
      const currentWidth = header.clientWidth;
      if (lastWide || currentWidth > lastHeaderWidth) {
        measure();
      }
      lastHeaderWidth = currentWidth;
    });

    observer.observe(header);
    observer.observe(menu);

    return () => {
      observer.disconnect();
    };
  }, []);

  return (
    <header ref={headerRef} className={isWide ? 'site-header is-wide' : 'site-header'}>
      <div ref={innerRef} className="app-container header-inner">
        <Link href="/" className="brand-link">
          <svg
            aria-hidden="true"
            width="24"
            height="24"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <path d="M12 2L4 5v6c0 5.25 3.4 10.1 8 11.4 4.6-1.3 8-6.15 8-11.4V5l-8-3z" />
            <circle cx="12" cy="10" r="2.2" />
            <path d="M12 12.2v4.3" />
          </svg>
          <span>Keyguard Passkey</span>
        </Link>

        <nav aria-label="Primary">
          <button
            type="button"
            className="menu-button"
            aria-controls={menuId}
            {...({ popovertarget: menuId, popovertargetaction: 'toggle' } as Record<
              string,
              string
            >)}
          >
            <svg
              aria-hidden="true"
              width="18"
              height="18"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
            >
              <line x1="4" y1="6" x2="20" y2="6" />
              <line x1="4" y1="12" x2="20" y2="12" />
              <line x1="4" y1="18" x2="20" y2="18" />
            </svg>
            <span>Menu</span>
          </button>

          <ul
            ref={menuRef}
            id={menuId}
            className="site-menu"
            {...(!isWide ? { popover: 'auto' } : {})}
          >
            {NAV_ITEMS.map((item) => {
              const isCurrent = pathname === item.href;
              return (
                <li key={item.href}>
                  <Link
                    href={item.href}
                    className="nav-link"
                    aria-current={isCurrent ? 'page' : undefined}
                  >
                    {item.label}
                  </Link>
                </li>
              );
            })}
          </ul>
        </nav>
      </div>
    </header>
  );
}
