// Optional behaviour for the docs. Every page reads and links correctly without it.
(() => {
  const root = document.documentElement;
  root.classList.add("js");

  // Small screens: the page list opens from the Menu button.
  const menu = document.querySelector(".menu");
  if (menu) {
    menu.hidden = false;
    const setOpen = (open) => {
      root.classList.toggle("nav-open", open);
      menu.setAttribute("aria-expanded", String(open));
    };
    menu.addEventListener("click", () => setOpen(!root.classList.contains("nav-open")));
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") setOpen(false);
    });
  }

  // The contents list starts closed where it sits above the article.
  const toc = document.querySelector(".toc");
  const wide = window.matchMedia("(min-width: 1180px)");
  if (toc) {
    const place = () => { toc.open = wide.matches; };
    place();
    wide.addEventListener("change", place);
    // Beside the article it is a fixed list, not a toggle.
    toc.querySelector("summary").addEventListener("click", (event) => {
      if (wide.matches) event.preventDefault();
    });

    // Mark the section being read.
    const links = new Map([...toc.querySelectorAll("a")].map((a) => [a.hash.slice(1), a]));
    const headings = [...links.keys()].map((id) => document.getElementById(id)).filter(Boolean);
    const mark = () => {
      const line = window.scrollY + 120;
      let current = headings[0];
      for (const heading of headings) {
        if (heading.offsetTop <= line) current = heading;
      }
      for (const [id, link] of links) link.classList.toggle("here", !!current && id === current.id);
    };
    document.addEventListener("scroll", mark, { passive: true });
    mark();
  }

  // Copy buttons on code blocks.
  if (navigator.clipboard) {
    for (const block of document.querySelectorAll("pre")) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "copy";
      button.textContent = "Copy";
      button.addEventListener("click", async () => {
        await navigator.clipboard.writeText(block.querySelector("code")?.innerText ?? block.innerText);
        button.textContent = "Copied";
        button.classList.add("done");
        setTimeout(() => {
          button.textContent = "Copy";
          button.classList.remove("done");
        }, 1600);
      });
      block.append(button);
    }
  }
})();
