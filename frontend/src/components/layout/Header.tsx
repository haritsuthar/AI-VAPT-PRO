import React from "react";
import { NavLink } from "react-router-dom";
import { Shield, Activity, FolderTree, Radar } from "lucide-react";

const links = [
  { to: "/", label: "Dashboard", icon: Activity, end: true },
  { to: "/scan", label: "New Scan", icon: Radar, end: false },
  { to: "/projects", label: "Projects", icon: FolderTree, end: false },
];

const Header: React.FC<{ running?: boolean }> = ({ running }) => (
  <header className="sticky top-0 z-20 border-b border-border/70 bg-background/80 backdrop-blur">
    <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-4 px-4 py-3">
      <div className="flex items-center gap-2">
        <Shield className="h-6 w-6 text-primary" />
        <h1 className="text-lg font-bold tracking-tight">AI-VAPT PRO</h1>
        <span className="rounded-full border border-primary/40 bg-primary/10 px-2 py-0.5 text-[10px] uppercase tracking-wider text-primary">v1.0</span>
      </div>
      <nav className="flex flex-1 flex-wrap items-center gap-1">
        {links.map((l) => (
          <NavLink
            key={l.to}
            to={l.to}
            end={l.end}
            className={({ isActive }) =>
              `flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm transition ${isActive ? "bg-primary/15 text-primary" : "text-muted-foreground hover:text-foreground"}`
            }
          >
            <l.icon className="h-4 w-4" /> {l.label}
          </NavLink>
        ))}
      </nav>
      {running && (
        <span className="flex items-center gap-2 rounded-full border border-sky-500/40 bg-sky-500/10 px-3 py-1 text-xs text-sky-300">
          <span className="h-2 w-2 animate-pulse rounded-full bg-sky-400" /> scan running
        </span>
      )}
    </div>
  </header>
);

export default Header;
