import { useEffect } from "react";

/** Adds body classes while a component is mounted (and removes them after). */
export default function useBodyClass(...classes) {
  const key = classes.join(" ");
  useEffect(() => {
    if (!key) return;
    const list = key.split(" ");
    document.body.classList.add(...list);
    return () => document.body.classList.remove(...list);
  }, [key]);
}
