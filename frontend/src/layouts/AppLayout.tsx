
import { useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import {
  Activity,
  BrainCircuit,
  Check,
  ChevronDown,
  Globe,
  History,
  LayoutDashboard,
  Loader2,
  LogOut,
  Menu,
  Radar,
  ShieldCheck,
  User,
  X,
} from "lucide-react";

import { useAuth } from "../contexts/AuthContext";
import {
  normalizeLanguage,
  translations,
  type SupportedLanguage,
} from "../i18n/translations";
import { updateLanguagePreference } from "../services/authApi";

const languageOptions: Array<{ code: SupportedLanguage; label: string }> = [
  { code: "en", label: "English" },
  { code: "hi", label: "हिन्दी" },
  { code: "mr", label: "मराठी" },
];

export function AppLayout() {
  const { user, setUser, logout } = useAuth();
  const navigate = useNavigate();

  const [mobileOpen, setMobileOpen] = useState(false);
  const [langMenuOpen, setLangMenuOpen] = useState(false);
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);
  const [savingLang, setSavingLang] = useState(false);

  const langMenuRef = useRef<HTMLDivElement>(null);
  const profileMenuRef = useRef<HTMLDivElement>(null);

  const currentLang = normalizeLanguage(user?.preferred_language);
  const t = translations[currentLang];

  const currentLangLabel =
    languageOptions.find((opt) => opt.code === currentLang)?.label ??
    "English";

  const avatarInitial = (
    user?.full_name?.trim() ||
    user?.username?.trim() ||
    user?.email?.trim() ||
    "U"
  )
    .charAt(0)
    .toUpperCase();

  // Profile is intentionally excluded from sidebar navigation.
  // Users can access it through the avatar dropdown.
  const navItems = [
    { to: "/", label: t.nav.dashboard, icon: LayoutDashboard },
    { to: "/scanner", label: t.nav.scanner, icon: Radar },
    { to: "/history", label: t.nav.history, icon: History },
    { to: "/anomaly", label: t.nav.anomaly, icon: BrainCircuit },
    { to: "/threatpulse", label: t.nav.threatpulse, icon: Activity },
  ];

  // Language menu outside-click and Escape handling.
  useEffect(() => {
    if (!langMenuOpen) return;

    const handleClickOutside = (event: MouseEvent) => {
      if (
        langMenuRef.current &&
        !langMenuRef.current.contains(event.target as Node)
      ) {
        setLangMenuOpen(false);
      }
    };

    const handleEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setLangMenuOpen(false);
      }
    };

    document.addEventListener("mousedown", handleClickOutside);
    document.addEventListener("keydown", handleEscape);

    return () => {
      document.removeEventListener("mousedown", handleClickOutside);
      document.removeEventListener("keydown", handleEscape);
    };
  }, [langMenuOpen]);

  // Profile dropdown outside-click and Escape handling.
  useEffect(() => {
    if (!profileMenuOpen) return;

    const handleClickOutside = (event: MouseEvent) => {
      if (
        profileMenuRef.current &&
        !profileMenuRef.current.contains(event.target as Node)
      ) {
        setProfileMenuOpen(false);
      }
    };

    const handleEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setProfileMenuOpen(false);
      }
    };

    document.addEventListener("mousedown", handleClickOutside);
    document.addEventListener("keydown", handleEscape);

    return () => {
      document.removeEventListener("mousedown", handleClickOutside);
      document.removeEventListener("keydown", handleEscape);
    };
  }, [profileMenuOpen]);

  const handleLanguageSelect = async (code: SupportedLanguage) => {
    if (code === currentLang || savingLang) {
      setLangMenuOpen(false);
      return;
    }

    setSavingLang(true);

    try {
      const updated = await updateLanguagePreference(code);
      setUser(updated);
      setLangMenuOpen(false);
    } finally {
      setSavingLang(false);
    }
  };

  const handleLogout = async () => {
    setMobileOpen(false);
    setProfileMenuOpen(false);

    await logout();
    navigate("/login", { replace: true });
  };

  const sidebarContent = (
    <div className="flex h-full flex-col">
      {/* Sidebar Branding */}
      <div className="flex items-center gap-3 px-5 py-5 border-b border-navy-600/60 shrink-0">
        <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyber-cyan/15 border border-cyber-cyan/40 text-cyber-cyan">
          <ShieldCheck className="h-5 w-5" />
        </div>

        <div>
          <p className="text-sm font-semibold tracking-wide text-white">
            CyberSentinel
          </p>
          <p className="text-[11px] text-slate-400">
            Threat Intelligence
          </p>
        </div>
      </div>

      {/* Sidebar Navigation */}
      <nav className="flex-1 overflow-y-auto space-y-1 px-3 py-4">
        {navItems.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            end={to === "/"}
            onClick={() => setMobileOpen(false)}
            className={({ isActive }) =>
              [
                "flex items-center justify-between rounded-lg px-3 py-2.5 text-sm font-medium transition-colors",
                isActive
                  ? "bg-cyber-cyan/15 text-cyber-cyan border border-cyber-cyan/30"
                  : "text-slate-300 hover:bg-navy-700/70 hover:text-white border border-transparent",
              ].join(" ")
            }
          >
            <span className="flex items-center gap-2.5">
              <Icon className="h-4 w-4 shrink-0" />
              {label}
            </span>
          </NavLink>
        ))}
      </nav>

      {/* Sidebar Logout */}
      <div className="border-t border-navy-600/60 p-3 shrink-0">
        <button
          type="button"
          onClick={() => void handleLogout()}
          className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-xs text-slate-300 hover:bg-risk-scam/15 hover:text-red-200 transition-colors"
        >
          <LogOut className="h-3.5 w-3.5" />
          {t.nav.logout}
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-navy-950">
      {/* Fixed Left Sidebar (Desktop) */}
      <aside className="hidden md:fixed md:inset-y-0 md:left-0 md:z-30 md:flex md:w-64 md:flex-col border-r border-navy-600/60 bg-navy-900/95">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer Sidebar */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex md:hidden">
          <div
            className="fixed inset-0 bg-black/60"
            onClick={() => setMobileOpen(false)}
          />

          <aside className="relative z-10 w-64 h-full bg-navy-900 border-r border-navy-600/60">
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              className="absolute right-3 top-4 rounded-md p-1 text-slate-400 hover:text-white"
              aria-label="Close navigation"
            >
              <X className="h-5 w-5" />
            </button>

            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex min-h-screen flex-1 flex-col min-w-0 md:pl-64">
        {/* Sticky Top Header */}
        <header className="sticky top-0 z-20 flex items-center justify-between gap-2 border-b border-navy-600/60 bg-navy-900/85 px-4 py-3 md:px-6 backdrop-blur-md">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded-md p-1.5 text-slate-300 hover:bg-navy-700 md:hidden shrink-0"
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>

            <span className="text-sm font-medium text-slate-300 truncate">
              {user
                ? `${t.nav.welcome}, ${user.full_name}`
                : "CyberSentinel"}
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {/* Language Selector */}
            <div ref={langMenuRef} className="relative">
              <button
                type="button"
                disabled={savingLang}
                onClick={() => setLangMenuOpen((prev) => !prev)}
                aria-haspopup="listbox"
                aria-expanded={langMenuOpen}
                aria-label="Select language"
                className="inline-flex items-center gap-1.5 rounded-full border border-navy-600 bg-navy-900/90 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:border-cyber-cyan/50 hover:text-cyber-cyan disabled:opacity-60 transition-colors"
              >
                {savingLang ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-cyber-cyan" />
                ) : (
                  <Globe className="h-3.5 w-3.5 text-cyber-cyan" />
                )}

                <span>{currentLangLabel}</span>

                <ChevronDown
                  className={`h-3 w-3 text-slate-400 transition-transform ${langMenuOpen ? "rotate-180" : ""
                    }`}
                />
              </button>

              {langMenuOpen && (
                <div
                  role="listbox"
                  aria-label="Supported languages"
                  className="absolute right-0 mt-2 w-36 rounded-xl border border-navy-600 bg-navy-900 p-1 shadow-xl shadow-black/50 z-40"
                >
                  {languageOptions.map((opt) => {
                    const selected = opt.code === currentLang;

                    return (
                      <button
                        key={opt.code}
                        type="button"
                        role="option"
                        aria-selected={selected}
                        onClick={() => void handleLanguageSelect(opt.code)}
                        className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-xs transition-colors ${selected
                            ? "bg-cyber-cyan/15 text-cyber-cyan font-medium"
                            : "text-slate-300 hover:bg-navy-800 hover:text-white"
                          }`}
                      >
                        <span>{opt.label}</span>

                        {selected && (
                          <Check className="h-3.5 w-3.5 text-cyber-cyan" />
                        )}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Security Status */}
            <span className="hidden sm:inline-flex items-center gap-1.5 rounded-full border border-cyber-cyan/30 bg-cyber-cyan/10 px-2.5 py-0.5 text-[11px] font-medium text-cyber-cyan">
              {t.nav.statusBadge}
            </span>

            {/* Profile Avatar and Dropdown */}
            <div ref={profileMenuRef} className="relative">
              <button
                type="button"
                onClick={() => setProfileMenuOpen((prev) => !prev)}
                aria-label="Open profile menu"
                aria-haspopup="menu"
                aria-expanded={profileMenuOpen}
                className="flex items-center gap-2 rounded-full border border-navy-600 bg-navy-900/90 p-1 pr-2 hover:border-cyber-cyan/50 transition-colors"
              >
                <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-cyber-cyan/40 bg-cyber-cyan/15 text-sm font-bold text-cyber-cyan">
                  {avatarInitial}
                </span>

                <span className="hidden lg:block max-w-28 truncate text-xs font-medium text-slate-200">
                  {user?.full_name || user?.username || "My Account"}
                </span>

                <ChevronDown
                  className={`h-3.5 w-3.5 text-slate-400 transition-transform ${profileMenuOpen ? "rotate-180" : ""
                    }`}
                />
              </button>

              {profileMenuOpen && (
                <div
                  role="menu"
                  aria-label="Profile menu"
                  className="absolute right-0 z-50 mt-2 w-64 overflow-hidden rounded-xl border border-navy-600 bg-navy-900 shadow-xl shadow-black/50"
                >
                  <div className="border-b border-navy-600/60 px-4 py-3">
                    <p className="truncate text-sm font-semibold text-white">
                      {user?.full_name || user?.username || "User"}
                    </p>
                    <p className="mt-1 truncate text-xs text-slate-400">
                      {user?.email || ""}
                    </p>
                  </div>

                  <div className="p-1.5">
                    {/* Profile remains accessible through avatar */}
                    <NavLink
                      to="/profile"
                      role="menuitem"
                      onClick={() => setProfileMenuOpen(false)}
                      className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2.5 text-sm text-slate-300 hover:bg-navy-800 hover:text-cyber-cyan transition-colors"
                    >
                      <User className="h-4 w-4" />
                      My Profile
                    </NavLink>

                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => void handleLogout()}
                      className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2.5 text-sm text-slate-300 hover:bg-risk-scam/15 hover:text-red-200 transition-colors"
                    >
                      <LogOut className="h-4 w-4" />
                      {t.nav.logout}
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Page Content */}
        <main className="flex-1 p-4 md:p-6 max-w-6xl w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
}

export default AppLayout;
