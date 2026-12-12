(function () {
    "use strict";
    var style = document.createElement("style");
    style.textContent = "dialog.mj-migration{width:min(440px,calc(100vw - 32px));padding:28px;border:1px solid rgba(139,148,158,.35);border-radius:16px;background:var(--bgColor-default,#0d1117);color:var(--fgColor-default,#f0f6fc);box-shadow:0 20px 60px rgba(0,0,0,.35)}dialog.mj-migration::backdrop{background:rgba(1,4,9,.72);backdrop-filter:blur(3px)}.mj-migration h2{margin:0 0 16px;font-size:22px}.mj-migration p{margin:0 0 22px;font-size:16px;line-height:1.75}.mj-migration a{word-break:break-all}.mj-migration-actions{display:flex;justify-content:flex-end;gap:12px;flex-wrap:wrap}@media(max-width:480px){.mj-migration-actions .btn{width:100%;text-align:center}}";
    document.head.appendChild(style);

    var dialog = document.createElement("dialog");
    dialog.className = "mj-migration";
    dialog.setAttribute("aria-labelledby", "mjMigrationTitle");
    dialog.setAttribute("aria-describedby", "mjMigrationDescription");

    var title = document.createElement("h2");
    title.id = "mjMigrationTitle";
    title.textContent = "博客已迁移";

    var description = document.createElement("p");
    description.id = "mjMigrationDescription";
    description.append("博客已迁至 ");
    var home = document.createElement("a");
    home.href = "https://pttermj.top/";
    home.textContent = "https://pttermj.top/";
    home.target = "_blank";
    home.rel = "noopener";
    description.appendChild(home);
    description.append("，以后内容更新均在新博客，旧博客将不再更新。");

    var actions = document.createElement("div");
    actions.className = "mj-migration-actions";
    var stay = document.createElement("button");
    stay.type = "button";
    stay.className = "btn";
    stay.textContent = "知道了，留在旧站";
    stay.addEventListener("click", function () { dialog.close(); });
    var visit = document.createElement("a");
    visit.className = "btn btn-primary";
    visit.href = "https://pttermj.top/";
    visit.target = "_blank";
    visit.rel = "noopener";
    visit.textContent = "前往新博客";
    actions.append(stay, visit);

    dialog.append(title, description, actions);
    document.body.appendChild(dialog);
    dialog.showModal();
})();
