import { ReactNode, useEffect, useRef, useState } from "react";
import { CheckIcon } from "./Icons";

interface Props {
  icon: ReactNode;
  label: string; // tooltip + accessible name
  buttonClass?: string;
  active?: boolean; // highlight the button (e.g. filters applied)
  badge?: number;
  align?: "left" | "right";
  disabled?: boolean;
  children: (close: () => void) => ReactNode;
}

/** A button that opens a small dropdown. Closes on outside click or Esc. */
export default function Menu({ icon, label, buttonClass = "icon-btn", active, badge, align = "right", disabled, children }: Props) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setOpen(false);
      }
    };
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey, true);
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey, true);
    };
  }, [open]);

  return (
    <div className="menu-wrap" ref={ref}>
      <button
        className={`${buttonClass} ${open || active ? "active" : ""}`}
        onClick={() => setOpen(!open)}
        title={label}
        aria-label={label}
        aria-haspopup="menu"
        aria-expanded={open}
        disabled={disabled}
      >
        {icon}
        {!!badge && <span className="menu-badge">{badge}</span>}
      </button>
      {open && (
        <div className={`menu ${align}`} role="menu">
          {children(() => setOpen(false))}
        </div>
      )}
    </div>
  );
}

interface ItemProps {
  onClick: () => void;
  children: ReactNode;
  icon?: ReactNode;
  checked?: boolean; // shows a check column when defined
  shortcut?: string;
  disabled?: boolean;
  danger?: boolean;
}

export function MenuItem({ onClick, children, icon, checked, shortcut, disabled, danger }: ItemProps) {
  return (
    <button
      className={`menu-item ${danger ? "danger" : ""}`}
      role={checked === undefined ? "menuitem" : "menuitemcheckbox"}
      aria-checked={checked}
      onClick={onClick}
      disabled={disabled}
    >
      {checked !== undefined && <span className="menu-check">{checked && <CheckIcon size={15} />}</span>}
      {icon && <span className="menu-icon">{icon}</span>}
      <span className="menu-label">{children}</span>
      {shortcut && <span className="menu-shortcut">{shortcut}</span>}
    </button>
  );
}

export const MenuSeparator = () => <div className="menu-sep" role="separator" />;
export const MenuHeading = ({ children }: { children: ReactNode }) => <div className="menu-heading">{children}</div>;
