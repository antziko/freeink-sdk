// Host test for shared faces: FtFonts over the same source and style share one FT_Face, each
// keeping its own FT_Size. Sizes must not leak into one another, results must match a private
// face, and the face must outlive whichever FtFont opened it (run under ASan).
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "FtFont.h"

using freeink::font::FtFont;
using freeink::font::GlyphBitmap;

namespace {

std::vector<uint8_t> readFile(const char* path) {
  FILE* f = fopen(path, "rb");
  if (!f) {
    fprintf(stderr, "cannot open %s\n", path);
    exit(1);
  }
  fseek(f, 0, SEEK_END);
  const long size = ftell(f);
  fseek(f, 0, SEEK_SET);
  std::vector<uint8_t> data(static_cast<size_t>(size));
  if (fread(data.data(), 1, data.size(), f) != data.size()) exit(1);
  fclose(f);
  return data;
}

int checks = 0;
int failures = 0;
void expect(bool cond, const char* what) {
  ++checks;
  if (!cond) {
    ++failures;
    fprintf(stderr, "FAIL: %s\n", what);
  }
}

struct Snapshot {
  int w = -1, h = -1, xoff = 0, yoff = 0, adv = 0;
  std::vector<uint8_t> px;
};
Snapshot snap(const GlyphBitmap* g) {
  Snapshot s;
  if (!g) return s;
  s.w = g->width;
  s.h = g->height;
  s.xoff = g->xoff;
  s.yoff = g->yoff;
  s.adv = g->advance;
  s.px.assign(g->pixels, g->pixels + size_t(g->width) * g->height);
  return s;
}
bool same(const Snapshot& a, const Snapshot& b) {
  return a.w == b.w && a.h == b.h && a.xoff == b.xoff && a.yoff == b.yoff && a.adv == b.adv && a.px == b.px;
}

struct Mem {
  const std::vector<uint8_t>* data;
};
unsigned long readMem(void* ctx, unsigned long offset, unsigned char* buffer, unsigned long count) {
  const auto* m = static_cast<Mem*>(ctx);
  if (offset >= m->data->size()) return 0;
  const unsigned long n = std::min<unsigned long>(count, m->data->size() - offset);
  std::memcpy(buffer, m->data->data() + offset, n);
  return n;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) return 2;
  const std::vector<uint8_t> data = readFile(argv[1]);
  const std::vector<uint8_t> copy = data;  // a different source: private faces

  // Reference results from private faces.
  FtFont ref16, ref32;
  expect(ref16.init(copy.data(), copy.size(), 16), "ref16 init");
  FtFont refBold;
  expect(refBold.init(copy.data(), copy.size(), 16, 700), "refBold init");
  expect(ref32.init(copy.data(), copy.size(), 32), "ref32 init");
  const uint32_t gidA = ref16.glyphId('A');
  const Snapshot r16 = snap(ref16.rasterizeGlyph26_6(gidA, 16 * 64));
  const Snapshot r32 = snap(ref32.rasterizeGlyph26_6(gidA, 32 * 64));
  expect(r16.w > 0 && r32.w > r16.w, "reference glyphs differ by size");

  {
    auto* a = new FtFont;
    FtFont b, bold;
    expect(a->init(data.data(), data.size(), 16), "a init");
    expect(b.init(data.data(), data.size(), 32), "b init");
    expect(bold.init(data.data(), data.size(), 16, 700), "bold init");
    expect(a->faceUsers() == 2 && b.faceUsers() == 2, "same source + style shares one face");
    expect(bold.faceUsers() == 1, "another weight keeps its own face");

    // Interleaved sizes: each FtFont renders at its own size, identical to a private face.
    const GlyphBitmap* ga = a->rasterizeGlyph26_6(gidA, 16 * 64);
    const Snapshot sa = snap(ga);
    const Snapshot sb = snap(b.rasterizeGlyph26_6(gidA, 32 * 64));
    expect(same(sa, r16), "shared 16px glyph matches private face");
    expect(same(sb, r32), "shared 32px glyph matches private face");
    expect(same(snap(ga), sa), "a's bitmap survives b's raster on the shared face");
    expect(same(snap(a->rasterizeGlyph26_6(gidA, 16 * 64)), r16), "a back at 16px after b");

    FtFont::LineMetrics ma, mb, mr;
    expect(a->lineMetrics26_6(16 * 64, ma) && b.lineMetrics26_6(32 * 64, mb) && ref32.lineMetrics26_6(32 * 64, mr),
           "line metrics");
    expect(mb.height26_6 == mr.height26_6 && ma.height26_6 < mb.height26_6, "line metrics per size");
    FtFont::GlyphMetrics gm;
    expect(b.metricsGlyph26_6(gidA, 32 * 64, gm) && gm.advance26_6 == b.lastLinearAdvance26_6(), "linear advance");
    expect(same(snap(bold.rasterizeGlyph26_6(gidA, 16 * 64)), snap(refBold.rasterizeGlyph26_6(gidA, 16 * 64))),
           "bold face matches private bold");

    // The opener goes first; the face must live on for b (ASan flags a use-after-free).
    delete a;
    expect(b.faceUsers() == 1, "a's exit leaves b the only user");
    expect(same(snap(b.rasterizeGlyph26_6(gidA, 32 * 64)), r32), "b renders after the opener is gone");

    // A new FtFont over the source joins b's face.
    FtFont c;
    expect(c.init(data.data(), data.size(), 16) && c.faceUsers() == 2, "late joiner shares");
    expect(same(snap(c.rasterizeGlyph26_6(gidA, 16 * 64)), r16), "late joiner renders at its size");
    // Re-init onto another size and source.
    expect(c.init(copy.data(), copy.size(), 32) && b.faceUsers() == 1, "re-init leaves the old face");
  }

  // Streamed sharing.
  {
    Mem m{&data};
    FtFont s16, s32;
    expect(s16.initStream(&readMem, &m, data.size(), 16), "stream 16 init");
    expect(s32.initStream(&readMem, &m, data.size(), 32), "stream 32 init");
    expect(s16.faceUsers() == 2, "streamed faces share");
    expect(same(snap(s32.rasterizeGlyph26_6(gidA, 32 * 64)), r32), "streamed 32px matches");
    s32.deinit();
    expect(same(snap(s16.rasterizeGlyph26_6(gidA, 16 * 64)), r16), "streamed 16px after other's deinit");
  }

  printf("%d/%d checks passed\n", checks - failures, checks);
  if (failures) return 1;
  printf("FtFont shared-face host test: OK\n");
  return 0;
}
