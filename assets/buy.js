/*
 * The buy page's checkout. This is the only script the site runs, and it runs only on /buy.
 *
 * It opens Paddle's overlay checkout for one price. Paddle.js itself is loaded by buy.html
 * from https://cdn.paddle.com/ and from nowhere else. After payment, Paddle sends the buyer
 * to /purchased.
 *
 * The live client-side token and the live price ids exist only after Paddle approves the
 * account. Never put a sandbox (test_) token or a sandbox price id in this file: the token
 * check below refuses anything that is not a live token, so a test token can never run here.
 */
(function () {
  "use strict";

  const TOKEN = "DRAFT-GAP-live-client-side-token";
  const PRICES = {
    support: "DRAFT-GAP-live-price-id-support",
    standard: "DRAFT-GAP-live-price-id-standard",
  };

  const SUCCESS_URL = "https://ducksinarow.dev/purchased";

  const statusEl = document.getElementById("checkout-status");
  const button = document.getElementById("open-checkout");

  /*
   * Show a message in the status element. The parts are plain strings, or { text, href }
   * for a link. Only textContent is used, so nothing from the URL can become markup.
   */
  function say(parts) {
    statusEl.textContent = "";
    parts.forEach(function (part) {
      if (typeof part === "string") {
        statusEl.appendChild(document.createTextNode(part));
      } else {
        const a = document.createElement("a");
        a.href = part.href;
        a.textContent = part.text;
        statusEl.appendChild(a);
      }
    });
  }

  /* Show a message, and show it again when the button is pressed, so the button is never dead. */
  function stop(parts) {
    say(parts);
    button.addEventListener("click", function () {
      say(parts);
    });
  }

  const QUOTE = [
    "You can ask for a quote from ",
    { text: "licensing@haruspex.systems", href: "mailto:licensing@haruspex.systems" },
    " instead.",
  ];

  // Only a live token may start Paddle. A sandbox token, or the placeholder above, stops here.
  if (!/^live_[a-zA-Z0-9]{27}$/.test(TOKEN)) {
    stop(["The online checkout is not set up yet. "].concat(QUOTE));
    return;
  }

  if (typeof Paddle === "undefined") {
    stop(["Paddle's checkout could not be loaded. Reload the page. "].concat(QUOTE));
    return;
  }

  // Without Paddle.Environment.set, Paddle uses its production environment. Do not call it.
  Paddle.Initialize({ token: TOKEN });

  const params = new URLSearchParams(window.location.search);

  // A payment link from Paddle carries _ptxn, and Paddle.js opens that transaction by itself.
  // A Checkout.open call here would take priority over it, so do nothing more. The button
  // reloads the page, which makes Paddle.js open the same transaction again.
  if (params.has("_ptxn")) {
    button.addEventListener("click", function () {
      window.location.reload();
    });
    return;
  }

  const item = params.get("item");
  const known =
    item !== null &&
    Object.prototype.hasOwnProperty.call(PRICES, item) &&
    PRICES[item].indexOf("pri_") === 0;

  if (!known) {
    stop([
      "We could not tell which product you want to buy. ",
      { text: "Choose one on the pricing page", href: "/pricing" },
      ".",
    ]);
    return;
  }

  function openCheckout() {
    Paddle.Checkout.open({
      items: [{ priceId: PRICES[item], quantity: 1 }],
      settings: { displayMode: "overlay", successUrl: SUCCESS_URL },
    });
  }

  // Open on load, and again whenever the buyer presses the button after closing the overlay.
  button.addEventListener("click", openCheckout);
  openCheckout();
})();
