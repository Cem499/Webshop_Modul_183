package ch.wiss.webshop.controller;

import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

import ch.wiss.webshop.model.Produkt;
import ch.wiss.webshop.service.ProduktService;

/**
 * Demo-Controller für SQL Injection (Modul 183).
 * Gibt eine HTML-Seite mit Suchfeld und Ergebnistabelle zurück.
 */
@Controller
public class SqlDemoController {

    @Autowired
    private ProduktService produktService;

    @GetMapping(value = "/sql-demo", produces = MediaType.TEXT_HTML_VALUE)
    @ResponseBody
    public String sqlDemo(@RequestParam(required = false, defaultValue = "") String name) {

        String sqlQuery = "SELECT * FROM produkte WHERE name LIKE '%" + name + "%'";

        StringBuilder html = new StringBuilder();
        html.append("<!DOCTYPE html><html lang='de'><head><meta charset='UTF-8'>");
        html.append("<meta name='viewport' content='width=device-width, initial-scale=1.0'>");
        html.append("<title>SQL Injection Demo — Modul 183</title>");
        html.append("<style>");
        html.append("* { margin: 0; padding: 0; box-sizing: border-box; }");
        html.append("body { font-family: 'Segoe UI', system-ui, sans-serif; background: #0f172a; color: #e2e8f0; min-height: 100vh; padding: 2rem; }");
        html.append(".container { max-width: 900px; margin: 0 auto; }");
        html.append("h1 { font-size: 2rem; font-weight: 700; margin-bottom: 0.25rem; color: #f8fafc; }");
        html.append(".subtitle { color: #94a3b8; margin-bottom: 2rem; font-size: 0.95rem; }");
        html.append(".search-box { background: #1e293b; border-radius: 12px; padding: 1.5rem; margin-bottom: 1.5rem; border: 1px solid #334155; }");
        html.append(".search-box label { display: block; font-weight: 600; margin-bottom: 0.5rem; color: #cbd5e1; }");
        html.append(".search-row { display: flex; gap: 0.75rem; }");
        html.append(".search-row input { flex: 1; padding: 0.75rem 1rem; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 1rem; outline: none; transition: border-color 0.2s; }");
        html.append(".search-row input:focus { border-color: #3b82f6; }");
        html.append(".search-row button { padding: 0.75rem 1.5rem; border-radius: 8px; border: none; background: #3b82f6; color: #fff; font-size: 1rem; font-weight: 600; cursor: pointer; transition: background 0.2s; }");
        html.append(".search-row button:hover { background: #2563eb; }");
        html.append(".sql-box { background: #1e293b; border-radius: 12px; padding: 1.25rem; margin-bottom: 1.5rem; border: 1px solid #334155; }");
        html.append(".sql-box .label { font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; margin-bottom: 0.5rem; }");
        html.append(".sql-box code { font-family: 'Cascadia Code', 'Fira Code', monospace; color: #f97316; font-size: 0.95rem; word-break: break-all; }");
        html.append(".payloads { background: #1e293b; border-radius: 12px; padding: 1.25rem; margin-bottom: 1.5rem; border: 1px solid #334155; }");
        html.append(".payloads .label { font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; margin-bottom: 0.75rem; }");
        html.append(".payload-btns { display: flex; gap: 0.5rem; flex-wrap: wrap; }");
        html.append(".payload-btns a { padding: 0.5rem 1rem; border-radius: 8px; background: #334155; color: #e2e8f0; text-decoration: none; font-family: monospace; font-size: 0.85rem; transition: background 0.2s; }");
        html.append(".payload-btns a:hover { background: #475569; }");
        html.append("table { width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 12px; overflow: hidden; border: 1px solid #334155; }");
        html.append("th { background: #334155; padding: 0.75rem 1rem; text-align: left; font-weight: 600; color: #cbd5e1; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.05em; }");
        html.append("td { padding: 0.75rem 1rem; border-top: 1px solid #334155; color: #e2e8f0; }");
        html.append("tr:hover td { background: #253349; }");
        html.append(".badge { display: inline-block; padding: 0.2rem 0.6rem; border-radius: 6px; font-size: 0.8rem; font-weight: 600; }");
        html.append(".badge-ok { background: #065f46; color: #6ee7b7; }");
        html.append(".badge-out { background: #7f1d1d; color: #fca5a5; }");
        html.append(".empty { text-align: center; padding: 3rem; color: #64748b; }");
        html.append(".result-count { color: #94a3b8; margin-bottom: 1rem; font-size: 0.9rem; }");
        html.append(".warning { background: #451a03; border: 1px solid #92400e; border-radius: 12px; padding: 1rem 1.25rem; margin-bottom: 1.5rem; color: #fbbf24; font-size: 0.9rem; }");
        html.append("</style></head><body>");
        html.append("<div class='container'>");
        html.append("<h1>SQL Injection Demo</h1>");
        html.append("<p class='subtitle'>Modul 183 — Applikationssicherheit</p>");

        html.append("<div class='warning'>⚠ Diese Seite demonstriert eine absichtliche SQL-Injection-Schwachstelle zu Schulungszwecken.</div>");

        // Suchfeld
        html.append("<div class='search-box'>");
        html.append("<label>Produktsuche</label>");
        html.append("<form method='GET' action='/sql-demo'>");
        html.append("<div class='search-row'>");
        html.append("<input type='text' name='name' placeholder='Suchbegriff eingeben...' value='").append(escapeHtml(name)).append("'>");
        html.append("<button type='submit'>Suchen</button>");
        html.append("</div></form></div>");

        // Payload-Buttons
        html.append("<div class='payloads'>");
        html.append("<div class='label'>Angriffs-Payloads zum Testen</div>");
        html.append("<div class='payload-btns'>");
        html.append("<a href=\"/sql-demo?name=' OR '1'='1\">&#39; OR &#39;1&#39;=&#39;1</a>");
        html.append("<a href=\"/sql-demo?name=' AND '1'='2\">&#39; AND &#39;1&#39;=&#39;2</a>");
        html.append("<a href='/sql-demo?name=Stuhl'>Stuhl (normal)</a>");
        html.append("</div></div>");

        // SQL-Query anzeigen
        if (!name.isEmpty()) {
            html.append("<div class='sql-box'>");
            html.append("<div class='label'>Ausgeführte SQL-Query</div>");
            html.append("<code>").append(escapeHtml(sqlQuery)).append("</code>");
            html.append("</div>");
        }

        // Ergebnisse
        if (!name.isEmpty()) {
            try {
                List<Produkt> produkte = produktService.sucheByName(name);
                html.append("<div class='result-count'>").append(produkte.size()).append(" Produkt(e) gefunden</div>");

                if (produkte.isEmpty()) {
                    html.append("<div class='empty'>Keine Produkte gefunden.</div>");
                } else {
                    html.append("<table><thead><tr>");
                    html.append("<th>ID</th><th>Name</th><th>Beschreibung</th><th>Preis</th><th>Bestand</th><th>Kategorie</th>");
                    html.append("</tr></thead><tbody>");
                    for (Produkt p : produkte) {
                        html.append("<tr>");
                        html.append("<td>").append(p.getId()).append("</td>");
                        html.append("<td><strong>").append(escapeHtml(p.getName())).append("</strong></td>");
                        html.append("<td>").append(escapeHtml(p.getBeschreibung() != null ? p.getBeschreibung() : "—")).append("</td>");
                        html.append("<td>CHF ").append(p.getPreis()).append("</td>");
                        html.append("<td>");
                        if (p.getBestand() > 0) {
                            html.append("<span class='badge badge-ok'>").append(p.getBestand()).append(" verfügbar</span>");
                        } else {
                            html.append("<span class='badge badge-out'>Ausverkauft</span>");
                        }
                        html.append("</td>");
                        html.append("<td>").append(p.getKategorie() != null ? escapeHtml(p.getKategorie().getName()) : "—").append("</td>");
                        html.append("</tr>");
                    }
                    html.append("</tbody></table>");
                }
            } catch (Exception e) {
                html.append("<div class='warning'>SQL-Fehler: ").append(escapeHtml(e.getMessage())).append("</div>");
            }
        }

        html.append("</div></body></html>");
        return html.toString();
    }

    private String escapeHtml(String input) {
        if (input == null) return "";
        return input.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }
}
