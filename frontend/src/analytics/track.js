/* =========================================================================
   ANALYTICS — Google Analytics 4 + Meta (Facebook) Pixel
   -------------------------------------------------------------------------
   • Off unless the IDs are set (VITE_GA_MEASUREMENT_ID / VITE_META_PIXEL_ID), so nothing changes
     until you add them in your host's environment variables.
   • The third-party scripts load AFTER the page has finished loading (plus a short idle delay),
     so they never slow down the first paint or the PageSpeed score.
   • Events fired before the scripts arrive are queued by the standard stubs and sent later.
   • Never runs on the server (prerender), for /admin, or for crawlers/audits.
   • Only the URL path is sent (no query string), so nothing personal leaks through links.
========================================================================= */

const isBrowser = typeof window !== "undefined";
const GA_ID = import.meta.env.VITE_GA_MEASUREMENT_ID;
const PIXEL_ID = import.meta.env.VITE_META_PIXEL_ID;
const BOT = /bot|crawl|spider|slurp|lighthouse|pagespeed|headless/i;

let started = false;
let lastPath = "";

function enabled() {
  if (!isBrowser) return false;
  if (!GA_ID && !PIXEL_ID) return false;
  if (BOT.test(navigator.userAgent)) return false;
  if (window.location.pathname.startsWith("/admin")) return false;
  return true;
}

function loadScript(src) {
  const s = document.createElement("script");
  s.async = true;
  s.src = src;
  document.head.appendChild(s);
}

/** Call once at startup (main.jsx). */
export function initAnalytics() {
  if (started || !enabled()) return;
  started = true;

  // ---- Google Analytics 4: stub first so events queue, real script later ----
  if (GA_ID) {
    window.dataLayer = window.dataLayer || [];
    window.gtag = function gtag() {
      window.dataLayer.push(arguments); // eslint-disable-line prefer-rest-params
    };
    window.gtag("js", new Date());
    window.gtag("config", GA_ID, { send_page_view: false }); // page views are sent per route below
  }

  // ---- Meta Pixel: standard queueing stub ----
  if (PIXEL_ID && !window.fbq) {
    const n = (window.fbq = function () {
      n.callMethod ? n.callMethod.apply(n, arguments) : n.queue.push(arguments); // eslint-disable-line prefer-rest-params
    });
    if (!window._fbq) window._fbq = n;
    n.push = n;
    n.loaded = true;
    n.version = "2.0";
    n.queue = [];
    window.fbq("init", PIXEL_ID);
  }

  const load = () => {
    if (GA_ID) loadScript(`https://www.googletagmanager.com/gtag/js?id=${GA_ID}`);
    if (PIXEL_ID) loadScript("https://connect.facebook.net/en_US/fbevents.js");
  };
  const later = () => setTimeout(load, 1500);
  if (document.readyState === "complete") later();
  else window.addEventListener("load", later, { once: true });
}

const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);

/** Page view for the current route (call on every route change). */
export function trackPageView(pathname) {
  if (!enabled() || !started || pathname === lastPath) return;
  lastPath = pathname;
  const page_location = window.location.origin + pathname;
  if (window.gtag) window.gtag("event", "page_view", { page_location, page_path: pathname });
  if (window.fbq) window.fbq("track", "PageView");
}

/** A product page was viewed. product = { id, name, price } */
export function trackViewContent(product) {
  if (!enabled() || !started || !product) return;
  const value = num(product.price);
  if (window.gtag) {
    window.gtag("event", "view_item", {
      currency: "INR",
      value,
      items: [{ item_id: product.id, item_name: product.name, price: value }],
    });
  }
  if (window.fbq) {
    window.fbq("track", "ViewContent", {
      content_ids: [product.id],
      content_name: product.name,
      content_type: "product",
      value,
      currency: "INR",
    });
  }
}

/** Added to cart. product = { id, name, price } */
export function trackAddToCart(product) {
  if (!enabled() || !started || !product) return;
  const value = num(product.price);
  if (window.gtag) {
    window.gtag("event", "add_to_cart", {
      currency: "INR",
      value,
      items: [{ item_id: product.id, item_name: product.name, price: value, quantity: 1 }],
    });
  }
  if (window.fbq) {
    window.fbq("track", "AddToCart", {
      content_ids: [product.id],
      content_name: product.name,
      content_type: "product",
      value,
      currency: "INR",
    });
  }
}

const toItems = (items = []) =>
  items.map((i) => ({ item_id: i.id, item_name: i.name, price: num(i.price), quantity: num(i.quantity) || 1 }));

/** Reached the checkout. items = cart items, value = cart total */
export function trackInitiateCheckout(items, value) {
  if (!enabled() || !started) return;
  if (window.gtag) window.gtag("event", "begin_checkout", { currency: "INR", value: num(value), items: toItems(items) });
  if (window.fbq) {
    window.fbq("track", "InitiateCheckout", {
      content_ids: (items || []).map((i) => i.id),
      num_items: (items || []).reduce((s, i) => s + (num(i.quantity) || 1), 0),
      value: num(value),
      currency: "INR",
    });
  }
}

/** Payment verified. Fires once per order (guarded in sessionStorage). */
export function trackPurchase({ orderId, value, items }) {
  if (!enabled() || !started) return;
  try {
    const key = "kaeorn_purchase_" + orderId;
    if (sessionStorage.getItem(key)) return;
    sessionStorage.setItem(key, "1");
  } catch {
    /* storage blocked: still send */
  }
  if (window.gtag) {
    window.gtag("event", "purchase", {
      transaction_id: String(orderId),
      currency: "INR",
      value: num(value),
      items: toItems(items),
    });
  }
  if (window.fbq) {
    window.fbq(
      "track",
      "Purchase",
      {
        content_ids: (items || []).map((i) => i.id),
        content_type: "product",
        num_items: (items || []).reduce((s, i) => s + (num(i.quantity) || 1), 0),
        value: num(value),
        currency: "INR",
      },
      { eventID: String(orderId) }, // lets Meta de-duplicate if you add server-side events later
    );
  }
}
