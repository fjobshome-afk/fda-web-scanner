import express from "express";
import { createServer as createViteServer } from "vite";
import dns from "dns/promises";

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json());

  // API routes FIRST
  app.get("/api/health", (req, res) => {
    res.json({ status: "ok" });
  });

  app.post("/api/fetch-url", async (req, res) => {
    try {
      const { url } = req.body;
      if (!url) {
        return res.status(400).json({ error: "URL is required" });
      }

      // Basic URL validation
      let targetUrl = url;
      if (!targetUrl.startsWith("http://") && !targetUrl.startsWith("https://")) {
        targetUrl = "https://" + targetUrl;
      }

      let parsedUrl;
      try {
        parsedUrl = new URL(targetUrl);
      } catch (e) {
        return res.status(400).json({ error: "Invalid URL format. Please provide a valid website address." });
      }

      let ipAddress = "Unknown";
      try {
        const lookupResult = await dns.lookup(parsedUrl.hostname);
        ipAddress = lookupResult.address;
      } catch (e) {
        console.error("DNS lookup failed for", parsedUrl.hostname, e);
      }

      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 30000);

      try {
        const response = await fetch(targetUrl, {
          headers: {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
          },
          signal: controller.signal,
        });
        clearTimeout(timeoutId);

        if (!response.ok) {
           if (response.body) {
             await response.body.cancel();
           }
           return res.status(response.status).json({ error: `Website returned an error: ${response.status} ${response.statusText}` });
        }

        // Limit response size to 5MB to prevent OOM crashes
        const MAX_SIZE = 5 * 1024 * 1024;
        let html = '';
        let size = 0;
        
        if (response.body) {
          const reader = response.body.getReader();
          const decoder = new TextDecoder();
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            
            size += value.length;
            if (size > MAX_SIZE) {
              await reader.cancel("Response too large");
              return res.status(413).json({ error: "Website response is too large to analyze (exceeds 5MB limit)." });
            }
            
            html += decoder.decode(value, { stream: true });
          }
          html += decoder.decode(); // flush
        } else {
          html = await response.text();
        }

        const headers: Record<string, string> = {};
        response.headers.forEach((value, key) => {
          headers[key] = value;
        });

        res.json({
          html,
          headers,
          status: response.status,
          url: response.url,
          ipAddress,
        });
      } catch (fetchError: any) {
        clearTimeout(timeoutId);
        if (fetchError.name !== 'AbortError') {
          console.error("Fetch error details:", fetchError);
        }
        if (fetchError.name === 'AbortError') {
          return res.status(504).json({ error: "Connection timed out. The website took too long to respond." });
        }
        if (fetchError.code === 'ENOTFOUND' || (fetchError.message && fetchError.message.includes('fetch failed'))) {
           return res.status(404).json({ error: "Website not found or unreachable. Please check the URL and try again." });
        }
        throw fetchError;
      }
    } catch (error: any) {
      console.error("Error fetching URL:", error);
      res.status(500).json({ error: error.message || "An unexpected error occurred while fetching the website." });
    }
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static("dist"));
  }

  // Catch-all for unmatched API routes
  app.all("/api/*", (req, res) => {
    res.status(404).json({ error: `API route not found: ${req.method} ${req.path}` });
  });

  // Global error handler to ensure JSON responses for API errors
  app.use((err: any, req: express.Request, res: express.Response, next: express.NextFunction) => {
    console.error("Global error:", err);
    if (req.path.startsWith("/api/")) {
      res.status(err.status || 500).json({ error: err.message || "Internal Server Error" });
    } else {
      next(err);
    }
  });

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
