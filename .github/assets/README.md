# README artwork

`render-readme-art.py` draws the banner, feature grid and workflow SVGs from `design.json`, once for light and once for dark mode. The colours come from the `@theme` block in `input.css`, the shield mark from `static/img/logo.png`. The illustrations explain the app; they are not screenshots.

## Regenerate

```sh
python3 .github/assets/render-readme-art.py            # SVGs, standard library only
python3 .github/assets/render-readme-art.py --social   # also .github/social-preview.png
```

`--social` needs Pillow and DejaVu Sans. Without them, run it in Docker:

```sh
docker run --rm -v "$PWD:/src" -w /src python:3.14-slim sh -c \
  'apt-get update -qq && apt-get install -y -qq fonts-dejavu-core && pip install -q pillow && python .github/assets/render-readme-art.py --social'
```

A repository administrator uploads the PNG under Settings → General → Social preview.

Rules for changes:

- Animate only `opacity`, `transform` and `stroke-dashoffset`. Loops last 4 to 12 seconds.
- The base style is the finished picture, because `prefers-reduced-motion` switches every animation off.
- System fonts only and no external files: GitHub shows the SVGs as `<img>`, which loads nothing else.
- Check light, dark and reduced motion at full width and at 390 px before committing.

The files are 3 to 5 KB each, so there is no minify step.

## Record a demo

The repository has no demo recording. To make one, start Vulfixx with test data only (see the quick start), then record the page with Playwright and convert it with ffmpeg. Work outside the repository; nothing here needs to be committed except the result.

```sh
npm init -y && npm install playwright && npx playwright install chromium
cat > demo.mjs <<'JS'
import { chromium } from 'playwright';
const browser = await chromium.launch();
const context = await browser.newContext({
  viewport: { width: 1280, height: 720 }, colorScheme: 'dark',
  recordVideo: { dir: 'video', size: { width: 1280, height: 720 } },
});
const page = await context.newPage();
await page.goto('http://localhost:8080/');
await page.waitForTimeout(2000);
// click through the feature you want to show
await context.close(); // writes video/*.webm
await browser.close();
JS
node demo.mjs

ffmpeg -i video/*.webm -c:v libx264 -crf 23 -pix_fmt yuv420p -movflags +faststart demo.mp4
ffmpeg -i video/*.webm -vf "fps=12,scale=960:-1" -c:v libwebp -quality 70 -loop 0 demo.webp
```

GitHub plays an MP4 only as an attachment: drop `demo.mp4` into an issue comment and paste the resulting URL on its own line in the README. Commit `demo.webp` (or a GIF) here, below 1 MB, and place it next to the video, because the attachment does not play outside github.com.
