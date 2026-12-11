#include "walklayout.h"
#include <commctrl.h>
#include <string.h>
#include <stdlib.h>

int wl_int_from_96dpi(int v, int dpi) {
    return (int)((float)v * (float)dpi / 96.0f + 0.5f);
}
static WLSize wl_size_from_96dpi(int w, int h, int dpi) {
    return wlsize(wl_int_from_96dpi(w, dpi), wl_int_from_96dpi(h, dpi));
}
static WLMargins wl_margins_from_96dpi(WLMargins m, int dpi) {
    WLMargins r;
    r.hnear = wl_int_from_96dpi(m.hnear, dpi);
    r.vnear = wl_int_from_96dpi(m.vnear, dpi);
    r.hfar = wl_int_from_96dpi(m.hfar, dpi);
    r.vfar = wl_int_from_96dpi(m.vfar, dpi);
    return r;
}

void wl_ctx_init(WLLayoutCtx *ctx, int dpi, HDC hdc) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->dpi = dpi;
    ctx->hdc = hdc;
}
void wl_ctx_free(WLLayoutCtx *ctx) {
    free(ctx->cache);
    ctx->cache = NULL;
    ctx->cache_len = ctx->cache_cap = 0;
}
static bool cache_get(WLLayoutCtx *ctx, WLItem *item, WLSize *out) {
    for (size_t i = 0; i < ctx->cache_len; i++)
        if (ctx->cache[i].item == item) { *out = ctx->cache[i].size; return true; }
    return false;
}
static void cache_put(WLLayoutCtx *ctx, WLItem *item, WLSize size) {
    if (ctx->cache_len == ctx->cache_cap) {
        ctx->cache_cap = ctx->cache_cap ? ctx->cache_cap * 2 : 64;
        ctx->cache = xrealloc(ctx->cache, ctx->cache_cap * sizeof(ctx->cache[0]));
    }
    ctx->cache[ctx->cache_len].item = item;
    ctx->cache[ctx->cache_len].size = size;
    ctx->cache_len++;
}

WLItem *wl_item_new(WLItemKind kind) {
    WLItem *i = xmalloc(sizeof(*i));
    memset(i, 0, sizeof(*i));
    i->kind = kind;
    i->visible = true;
    i->alignment = ALIGN_HV_DEFAULT;
    return i;
}
void wl_item_free(WLItem *item) {
    if (!item) return;
    for (size_t k = 0; k < item->nchildren; k++) wl_item_free(item->children[k]);
    free(item->children);
    if (item->children_box) wl_item_free(item->children_box);
    free(item);
}
void wl_item_add(WLItem *parent, WLItem *child) {
    parent->children = xrealloc(parent->children, (parent->nchildren + 1) * sizeof(WLItem *));
    parent->children[parent->nchildren++] = child;
    child->parent = parent;
}

/* ---------- text measuring (walk window.go calculateTextSize) ---------- */
WLSize wl_measure_text(WLLayoutCtx *ctx, HWND hwnd, const WCHAR *text, HFONT font, int width) {
    HDC hdc = ctx->hdc;
    HDC own = NULL;
    if (!hdc) {
        own = GetDC(hwnd);
        hdc = own;
    }
    WLSize size = wlsize(0, 0);
    if (!hdc) return size;
    HGDIOBJ old = font ? SelectObject(hdc, font) : NULL;
    if (width > 0) {
        /* measureTextForDPI: DrawTextEx with DT_WORDBREAK|DT_EDITCONTROL|DT_NOPREFIX */
        RECT rc = {0, 0, width, 9999999};
        DrawTextW(hdc, text, -1, &rc, DT_WORDBREAK | DT_EDITCONTROL | DT_NOPREFIX | DT_CALCRECT);
        size.width = rc.right - rc.left;
        size.height = rc.bottom - rc.top;
    } else {
        /* calculateTextSize (width==0) sums GetTextExtentPoint32 per line,
         * trimming a trailing "\r " from each line. */
        const WCHAR *p = text;
        while (1) {
            const WCHAR *nl = wcschr(p, L'\n');
            size_t len = nl ? (size_t)(nl - p) : wcslen(p);
            /* TrimRight(line, "\r ") */
            while (len > 0 && (p[len - 1] == L'\r' || p[len - 1] == L' ')) len--;
            if (len > 0) {
                SIZE s;
                if (GetTextExtentPoint32W(hdc, p, (int)len, &s)) {
                    size.width = wl_maxi(size.width, (int)s.cx);
                    size.height += (int)s.cy;
                }
            }
            if (!nl) break;
            p = nl + 1;
        }
    }
    if (old) SelectObject(hdc, old);
    if (own) ReleaseDC(hwnd, own);
    return size;
}

/* ---------- item size rules ---------- */
static int box_layout_flags(WLItem *item);
static WLSize wl_item_ideal_size(WLItem *item, WLLayoutCtx *ctx);

static WLSize item_min_size(WLItem *item, WLLayoutCtx *ctx) {
    if (item->kind == WL_ITEM_BOX || item->kind == WL_ITEM_GROUPBOX) {
        WLSize child_min;
        if (item->kind == WL_ITEM_GROUPBOX) {
            /* groupBoxLayoutItem.MinSize */
            child_min = wl_min_size_effective(ctx, item->children_box);
            child_min.width += item->composite_pos_x * 2;
            child_min.height += item->composite_pos_y + 2;
            return child_min;
        }
        /* boxLayoutItem.MinSize -> MinSizeForSize(geometry.ClientSize) */
        WLSize s = wlsize(0, 0);
        WLMargins m = wl_margins_from_96dpi(item->margins96, ctx->dpi);
        int spacing = wl_int_from_96dpi(item->spacing96, ctx->dpi);
        s.width = m.hnear + m.hfar;
        s.height = m.vnear + m.vfar;
        int max_secondary = 0;
        for (size_t k = 0; k < item->nchildren; k++) {
            WLItem *ch = item->children[k];
            WLSize mn = wl_min_size_effective(ctx, ch);
            int w = mn.width, h = mn.height;
            if (ch->has_hfw && ch->height_for_width)
                h = ch->height_for_width(ch, w, ctx);
            if (item->orientation == 0) {
                max_secondary = wl_maxi(max_secondary, h);
                s.width += w;
            } else {
                max_secondary = wl_maxi(max_secondary, w);
                s.height += h;
            }
        }
        if (item->nchildren > 0) {
            if (item->orientation == 0) {
                s.width += (int)(item->nchildren - 1) * spacing;
                s.height += max_secondary;
            } else {
                s.height += (int)(item->nchildren - 1) * spacing;
                s.width += max_secondary;
            }
        }
        return s;
    }
    if (item->has_min_sizer) return item->min_size_calc;
    if (item->has_ideal_sizer) return item->ideal_size;
    return wlsize(0, 0);
}

/* IdealSizer: boxLayoutItem.IdealSize() == MinSize(); groupBoxLayoutItem.IdealSize()
 * adds compositePos.Y to the composite child's ideal height. */
static WLSize wl_item_ideal_size(WLItem *item, WLLayoutCtx *ctx) {
    if (item->kind == WL_ITEM_GROUPBOX) {
        WLSize s = wl_item_ideal_size(item->children_box, ctx);
        s.height += item->composite_pos_y;
        return s;
    }
    if (item->kind == WL_ITEM_BOX) return item_min_size(item, ctx);
    if (item->has_ideal_sizer) return item->ideal_size;
    return wlsize(0, 0);
}

WLSize wl_min_size_effective(WLLayoutCtx *ctx, WLItem *item) {
    WLSize cached;
    if (cache_get(ctx, item, &cached)) return cached;
    WLSize s = item_min_size(item, ctx);
    WLSize size = wl_max_size(item->min_size, s);
    if (item->max_size.width > 0 && size.width > item->max_size.width) size.width = item->max_size.width;
    if (item->max_size.height > 0 && size.height > item->max_size.height) size.height = item->max_size.height;
    cache_put(ctx, item, size);
    return size;
}

static int item_layout_flags(WLItem *item) {
    switch (item->kind) {
    case WL_ITEM_STATIC:
    case WL_ITEM_BUTTON:
    case WL_ITEM_LINEEDIT:
    case WL_ITEM_TEXTEDIT:
    case WL_ITEM_IMAGEVIEW:
        return item->flags;
    case WL_ITEM_SPACER:
        return LF_SHRINKABLE_HORZ | LF_GROWABLE_HORZ | LF_GREEDY_HORZ |
               LF_SHRINKABLE_VERT | LF_GROWABLE_VERT | LF_GREEDY_VERT;
    case WL_ITEM_BOX:
    case WL_ITEM_GROUPBOX:
        return box_layout_flags(item);
    }
    return 0;
}

static bool should_layout_item(WLItem *item) {
    if (!item) return false;
    if (item->kind == WL_ITEM_SPACER) return true;
    return item->visible || item->consume_when_invisible;
}

typedef struct {
    WLItem *item;
    int pref_size;
    int min_size;
    int max_size;
    int stretch;
    bool greedy;
    int index;
    bool is_spacer;
} BoxInfo;

static int box_info_cmp(const void *pa, const void *pb) {
    const BoxInfo *a = pa, *b = pb;
    bool a_sp = a->is_spacer, b_sp = b->is_spacer;
    if (a->greedy == b->greedy) {
        if (a_sp == b_sp) {
            int min_diff = a->min_size - b->min_size;
            if (min_diff == 0) {
                /* Go compares maxSize/stretch */
                int av = b->max_size == 0 ? 0 : a->max_size / a->stretch;
                int bv = a->max_size == 0 ? 0 : b->max_size / b->stretch;
                (void)av; (void)bv;
                return (a->max_size / a->stretch) < (b->max_size / b->stretch) ? -1 : 1;
            }
            return min_diff > 0 ? -1 : 1;
        }
        return b_sp ? -1 : 1;
    }
    return a->greedy ? -1 : 1;
}

/* itemsToLayout: filter invisible and zero-flag items */
static size_t items_to_layout(WLItem **all, size_t n, WLItem **out, size_t outcap, WLLayoutCtx *ctx) {
    size_t count = 0;
    for (size_t i = 0; i < n; i++) {
        WLItem *item = all[i];
        if (!should_layout_item(item)) continue;
        WLSize ideal = wlsize(0, 0);
        if (!item->has_hfw && item->has_ideal_sizer) ideal = wl_item_ideal_size(item, ctx);
        if (ideal.width == 0 && ideal.height == 0 && item_layout_flags(item) == 0) continue;
        if (count < outcap) out[count++] = item;
    }
    return count;
}

/* boxLayoutItems: produce bounds for each laid out item */
static void box_layout_items(WLItem *container, WLLayoutCtx *ctx, WLRect bounds,
                             WLItem **items, size_t nitems, WLRect *results) {
    if (nitems == 0) return;
    int dpi = ctx->dpi;
    WLMargins margins = wl_margins_from_96dpi(container->margins96, dpi);
    int spacing = wl_int_from_96dpi(container->spacing96, dpi);
    bool horizontal = container->orientation == 0;

    /* Zeroed: several entries are only assigned conditionally below and are
     * read unconditionally (shrinkable_amount1[i], sizes[i], ...). */
    int *stretch_factors = xcalloc(nitems, sizeof(int));
    int *min_sizes = xcalloc(nitems, sizeof(int));
    int *max_sizes = xcalloc(nitems, sizeof(int));
    int *sizes = xcalloc(nitems, sizeof(int));
    int *pref_sizes2 = xcalloc(nitems, sizeof(int));
    int *shrinkable_amount1 = xcalloc(nitems, sizeof(int));
    bool *shrinkable2 = xcalloc(nitems, sizeof(bool));
    bool *growable2 = xcalloc(nitems, sizeof(bool));
    BoxInfo *info = xcalloc(nitems, sizeof(BoxInfo));

    int greedy_non_spacer = 0, greedy_spacer = 0;
    int stretch_total[3] = {0, 0, 0};
    int min_sizes_remaining = 0;
    int shrinkable_amount1_total = 0;

    for (size_t i = 0; i < nitems; i++) {
        WLItem *item = items[i];
        int sf = 1; /* stretch factor: no SetStretchFactor used except logs group */
        stretch_factors[i] = sf;
        int flags = item_layout_flags(item);
        WLSize max = item->max_size;
        WLSize pref = wlsize(0, 0);
        if (!item->has_hfw && item->has_ideal_sizer) pref = wl_item_ideal_size(item, ctx);

        if (horizontal) {
            growable2[i] = (flags & LF_GROWABLE_VERT) != 0;
            min_sizes[i] = wl_min_size_effective(ctx, item).width;
            if (max.width > 0) max_sizes[i] = max.width;
            else if (pref.width > 0 && !(flags & LF_GROWABLE_HORZ)) max_sizes[i] = pref.width;
            else max_sizes[i] = 32768;
            pref_sizes2[i] = pref.height;
            info[i].pref_size = pref.width;
            info[i].greedy = (flags & LF_GREEDY_HORZ) != 0;
        } else {
            growable2[i] = (flags & LF_GROWABLE_HORZ) != 0;
            if (item->has_hfw && item->height_for_width)
                min_sizes[i] = item->height_for_width(item, bounds.width - margins.hnear - margins.hfar, ctx);
            else
                min_sizes[i] = wl_min_size_effective(ctx, item).height;
            if (max.height > 0) max_sizes[i] = max.height;
            else if (item->has_hfw && !(flags & LF_GROWABLE_VERT) && item->height_for_width)
                max_sizes[i] = min_sizes[i];
            else if (pref.height > 0 && !(flags & LF_GROWABLE_VERT)) max_sizes[i] = pref.height;
            else max_sizes[i] = 32768;
            pref_sizes2[i] = pref.width;
            info[i].pref_size = pref.height;
            info[i].greedy = (flags & LF_GREEDY_VERT) != 0;
        }
        info[i].index = (int)i;
        info[i].min_size = min_sizes[i];
        info[i].max_size = max_sizes[i];
        info[i].stretch = sf;
        info[i].item = item;
        info[i].is_spacer = item->kind == WL_ITEM_SPACER;

        if ((horizontal && (flags & (LF_SHRINKABLE_HORZ | LF_GROWABLE_HORZ | LF_GREEDY_HORZ)) == LF_SHRINKABLE_HORZ) ||
            (!horizontal && (flags & (LF_SHRINKABLE_VERT | LF_GROWABLE_VERT | LF_GREEDY_VERT)) == LF_SHRINKABLE_VERT)) {
            int amount = info[i].pref_size - min_sizes[i];
            if (amount > 0) {
                shrinkable_amount1[i] = amount;
                shrinkable_amount1_total += amount;
            }
        }
        shrinkable2[i] = (horizontal && (flags & LF_SHRINKABLE_VERT)) ||
                         (!horizontal && (flags & LF_SHRINKABLE_HORZ));

        if (shrinkable_amount1[i] > 0) min_sizes_remaining += info[i].pref_size;
        else min_sizes_remaining += min_sizes[i];

        if (info[i].greedy) {
            if (item->kind != WL_ITEM_SPACER) { greedy_non_spacer++; stretch_total[0] += sf; }
            else { greedy_spacer++; stretch_total[1] += sf; }
        } else {
            stretch_total[2] += sf;
        }
    }

    /* Stable sort by Walk's Less (insertion sort keeps original order for ties) */
    for (size_t i = 1; i < nitems; i++) {
        BoxInfo key = info[i];
        size_t j = i;
        while (j > 0 && box_info_cmp(&key, &info[j - 1]) < 0) {
            info[j] = info[j - 1];
            j--;
        }
        info[j] = key;
    }

    int start1, start2, space1, space2;
    if (horizontal) {
        start1 = bounds.x + margins.hnear;
        start2 = bounds.y + margins.vnear;
        space1 = bounds.width - margins.hnear - margins.hfar;
        space2 = bounds.height - margins.vnear - margins.vfar;
    } else {
        start1 = bounds.y + margins.vnear;
        start2 = bounds.x + margins.hnear;
        space1 = bounds.height - margins.vnear - margins.vfar;
        space2 = bounds.width - margins.hnear - margins.hfar;
    }

    int spacing_remaining = spacing * (int)(nitems - 1);
    /* Walk computes this once before distributing space; it must not be
     * recomputed from the shrinking space1 inside the loop. */
    double excess = (double)(space1 - min_sizes_remaining - spacing_remaining);

    int offsets[3] = {0, greedy_non_spacer, greedy_non_spacer + greedy_spacer};
    int counts[3] = {greedy_non_spacer, greedy_spacer, (int)nitems - greedy_non_spacer - greedy_spacer};

    for (int i = 0; i < 3; i++) {
        int stretch_remaining = stretch_total[i];
        for (int j = 0; j < counts[i]; j++) {
            BoxInfo inf = info[offsets[i] + j];
            int k = inf.index;
            int stretch = stretch_factors[k];
            int mn = inf.min_size;
            int mx = inf.max_size;
            int size;
            bool corrected = false;
            if (shrinkable_amount1[k] > 0) {
                size = inf.pref_size;
                if (excess < 0.0) {
                    double share = -excess / (double)shrinkable_amount1_total * (double)shrinkable_amount1[k];
                    int cut = (int)(share + 0.5);
                    size -= wl_mini(shrinkable_amount1[k], cut);
                    corrected = true;
                }
            } else {
                size = mn;
            }
            if (!corrected && mn < mx) {
                double excess_space = (double)(space1 - min_sizes_remaining - spacing_remaining);
                double add = excess_space * (double)stretch / (double)(stretch_remaining != 0 ? stretch_remaining : 1);
                size += (int)(add < 0 ? add - 0.5 : add + 0.5);
                if (size < mn) size = mn;
                else if (size > mx) size = mx;
            }
            sizes[k] = size;
            if (shrinkable_amount1[k] > 0) min_sizes_remaining -= inf.pref_size;
            else min_sizes_remaining -= mn;
            stretch_remaining -= stretch;
            space1 -= (size + spacing);
            spacing_remaining -= spacing;
        }
    }

    int excess_total = space1 - min_sizes_remaining - spacing_remaining;
    int excess_share = excess_total / (int)nitems;
    int half_excess_share = excess_total / ((int)nitems * 2);
    int p1 = start1;
    int alignment = container->container_alignment;

    for (size_t i = 0; i < nitems; i++) {
        WLItem *item = items[i];
        int s1 = sizes[i];
        int s2;
        if (item->has_hfw && item->height_for_width && horizontal)
            s2 = item->height_for_width(item, s1, ctx);
        else if (shrinkable2[i] || growable2[i])
            s2 = space2;
        else
            s2 = pref_sizes2[i];

        int align = item->alignment;
        if (align == ALIGN_HV_DEFAULT) align = alignment;

        int x, y, w, h, p2;
        if (horizontal) {
            switch (align) {
            case ALIGN_H_NEAR_V_NEAR: case ALIGN_H_NEAR_V_CENTER: case ALIGN_H_NEAR_V_FAR: break;
            case ALIGN_H_FAR_V_NEAR: case ALIGN_H_FAR_V_CENTER: case ALIGN_H_FAR_V_FAR: p1 += excess_share; break;
            default: p1 += half_excess_share; break;
            }
            switch (align) {
            case ALIGN_H_NEAR_V_NEAR: case ALIGN_H_CENTER_V_NEAR: case ALIGN_H_FAR_V_NEAR: p2 = start2; break;
            case ALIGN_H_NEAR_V_FAR: case ALIGN_H_CENTER_V_FAR: case ALIGN_H_FAR_V_FAR: p2 = start2 + space2 - s2; break;
            default: p2 = start2 + (space2 - s2) / 2; break;
            }
            x = p1; y = p2; w = s1; h = s2;
        } else {
            switch (align) {
            case ALIGN_H_NEAR_V_NEAR: case ALIGN_H_CENTER_V_NEAR: case ALIGN_H_FAR_V_NEAR: break;
            case ALIGN_H_NEAR_V_FAR: case ALIGN_H_CENTER_V_FAR: case ALIGN_H_FAR_V_FAR: p1 += excess_share; break;
            default: p1 += half_excess_share; break;
            }
            switch (align) {
            case ALIGN_H_NEAR_V_NEAR: case ALIGN_H_NEAR_V_CENTER: case ALIGN_H_NEAR_V_FAR: p2 = start2; break;
            case ALIGN_H_FAR_V_NEAR: case ALIGN_H_FAR_V_CENTER: case ALIGN_H_FAR_V_FAR: p2 = start2 + space2 - s2; break;
            default: p2 = start2 + (space2 - s2) / 2; break;
            }
            x = p2; y = p1; w = s2; h = s1;
        }

        if (horizontal) {
            switch (align) {
            case ALIGN_H_NEAR_V_NEAR: case ALIGN_H_NEAR_V_CENTER: case ALIGN_H_NEAR_V_FAR: p1 += excess_share; break;
            case ALIGN_H_FAR_V_NEAR: case ALIGN_H_FAR_V_CENTER: case ALIGN_H_FAR_V_FAR: break;
            default: p1 += half_excess_share; break;
            }
        } else {
            switch (align) {
            case ALIGN_H_NEAR_V_NEAR: case ALIGN_H_CENTER_V_NEAR: case ALIGN_H_FAR_V_NEAR: p1 += excess_share; break;
            case ALIGN_H_NEAR_V_FAR: case ALIGN_H_CENTER_V_FAR: case ALIGN_H_FAR_V_FAR: break;
            default: p1 += half_excess_share; break;
            }
        }

        p1 += s1 + spacing;
        results[i].x = x;
        results[i].y = y;
        results[i].width = w;
        results[i].height = h;
    }

    free(stretch_factors);
    free(min_sizes);
    free(max_sizes);
    free(sizes);
    free(pref_sizes2);
    free(shrinkable_amount1);
    free(shrinkable2);
    free(growable2);
    free(info);
}

static int box_layout_flags(WLItem *item) {
    if (item->kind == WL_ITEM_GROUPBOX)
        return item_layout_flags(item->children_box);
    if (item->nchildren == 0)
        return LF_SHRINKABLE_HORZ | LF_SHRINKABLE_VERT | LF_GROWABLE_HORZ | LF_GROWABLE_VERT;
    int flags = 0;
    for (size_t k = 0; k < item->nchildren; k++) {
        WLItem *ch = item->children[k];
        if (!should_layout_item(ch)) continue;
        flags |= item_layout_flags(ch);
    }
    return flags;
}

/* ---------- declarative constructors (size rules from Walk) ---------- */

/* dialogBaseUnits (walk window.go): base.width = (extent("ABC...z").cx / 26 + 1) / 2,
 * base.height = tmHeight for the widget's own font; then
 * dialogBaseUnitsToPixels = MulDiv(dlu.w, base.w, 4) / MulDiv(dlu.h, base.h, 8). */
static WLSize dialog_base_units_to_pixels(HWND hwnd, int w, int h) {
    static const WCHAR kAlpha[] =
        L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    HDC hdc = GetDC(hwnd);
    int bw = 8, bh = 16;
    if (hdc) {
        /* Walk measures with the widget's own font. */
        HFONT font = hwnd ? (HFONT)SendMessageW(hwnd, WM_GETFONT, 0, 0) : NULL;
        HGDIOBJ old = font ? SelectObject(hdc, font) : NULL;
        TEXTMETRICW tm;
        SIZE s;
        if (GetTextMetricsW(hdc, &tm)) bh = (int)tm.tmHeight;
        if (GetTextExtentPoint32W(hdc, kAlpha, 52, &s)) bw = (int)((s.cx / 26 + 1) / 2);
        if (old) SelectObject(hdc, old);
        ReleaseDC(hwnd, hdc);
    }
    return wlsize(MulDiv(w, bw, 4), MulDiv(h, bh, 8));
}

WLItem *wl_static(const WCHAR *text, HFONT font, int text_alignment_2d, int dpi) {
    return wl_static_colored(text, font, text_alignment_2d, dpi, RGB(0, 0, 0));
}

WLItem *wl_static_colored(const WCHAR *text, HFONT font, int text_alignment_2d, int dpi, COLORREF color) {
    (void)color;
    WLItem *i = wl_item_new(WL_ITEM_STATIC);
    /* staticLayoutItem: flags GrowableHorz when text alignment != Near */
    bool is_near = (text_alignment_2d == ALIGN_H_NEAR_V_NEAR ||
                    text_alignment_2d == ALIGN_H_NEAR_V_CENTER ||
                    text_alignment_2d == ALIGN_H_NEAR_V_FAR);
    i->flags = is_near ? 0 : LF_GROWABLE_HORZ;
    i->alignment = ALIGN_H_NEAR_V_CENTER; /* static.init: SetAlignment(AlignHNearVCenter) */
    /* idealSize = calculateTextSize() (no WS_BORDER on these labels) */
    WLLayoutCtx tmp;
    wl_ctx_init(&tmp, dpi, NULL);
    i->ideal_size = wl_measure_text(&tmp, NULL, text, font, 0);
    wl_ctx_free(&tmp);
    i->has_ideal_sizer = true;
    i->has_min_sizer = true;
    i->min_size_calc = i->ideal_size; /* not shrinkable -> MinSize == idealSize */
    return i;
}

WLItem *wl_button(const WCHAR *text, HFONT font, int dpi) {
    (void)font; (void)dpi; (void)text;
    WLItem *i = wl_item_new(WL_ITEM_BUTTON);
    i->flags = LF_GROWABLE_HORZ; /* pushButtonLayoutItem.LayoutFlags */
    /* idealSize via BCM_GETIDEALSIZE on the real button; computed by the
     * caller through wl_button_from_hwnd below. */
    i->has_ideal_sizer = true;
    i->has_min_sizer = true;
    WLSize min = dialog_base_units_to_pixels(NULL, 50, 14);
    i->ideal_size = min;
    i->min_size_calc = min;
    return i;
}

/* Refine a button item with the real control's BCM_GETIDEALSIZE result. */
void wl_button_measure(WLItem *i, HWND button_hwnd) {
    SIZE s;
    s.cx = 0; s.cy = 0;
    if (SendMessageW(button_hwnd, BCM_GETIDEALSIZE, 0, (LPARAM)&s)) {
        WLSize min = dialog_base_units_to_pixels(button_hwnd, 50, 14);
        WLSize ideal = wlsize(wl_maxi((int)s.cx, min.width), wl_maxi((int)s.cy, min.height));
        i->ideal_size = ideal;
        i->min_size_calc = ideal;
    }
}

WLItem *wl_lineedit(HWND hwnd_edit, HFONT font, int dpi) {
    (void)dpi;
    WLItem *i = wl_item_new(WL_ITEM_LINEEDIT);
    /* lineEditLayoutItem: ShrinkableHorz|GrowableHorz (MaxLength default 32767 > 29 -> GreedyHorz) */
    i->flags = LF_SHRINKABLE_HORZ | LF_GROWABLE_HORZ | LF_GREEDY_HORZ;
    i->has_ideal_sizer = true;
    i->has_min_sizer = true;
    /* sizeHintForLimit(29) / sizeHintForLimit(1): charWidth * (n+1) */
    HDC hdc = GetDC(hwnd_edit);
    int char_width = 8;
    if (hdc) {
        HGDIOBJ old = font ? SelectObject(hdc, font) : NULL;
        SIZE s;
        WCHAR m = L'M';
        if (GetTextExtentPoint32W(hdc, &m, 1, &s)) char_width = (int)s.cx;
        if (old) SelectObject(hdc, old);
        ReleaseDC(hwnd_edit, hdc);
    }
    WLSize base = dialog_base_units_to_pixels(hwnd_edit, 50, 12);
    i->ideal_size = wlsize(char_width * (29 + 1), base.height);
    i->min_size_calc = wlsize(char_width * (1 + 1), base.height);
    return i;
}

/* TextEdit (non-compact): MinSize = dialogBaseUnits(20,12); IdealSize = 100x100@96dpi;
 * HasHeightForWidth = false; flags Greedy both ways. */
static int textedit_height_for_width(WLItem *self, int width, WLLayoutCtx *ctx) {
    (void)self; (void)width; (void)ctx;
    return 0;
}

WLItem *wl_textedit(HWND hwnd_edit, HFONT font, int dpi, const WCHAR *text) {
    (void)text;
    WLItem *i = wl_item_new(WL_ITEM_TEXTEDIT);
    i->flags = LF_SHRINKABLE_HORZ | LF_GROWABLE_HORZ | LF_GREEDY_HORZ |
               LF_GREEDY_VERT | LF_GROWABLE_VERT | LF_SHRINKABLE_VERT;
    i->compact_height = false;
    i->has_hfw = false;
    i->height_for_width = textedit_height_for_width;
    i->has_ideal_sizer = true;
    i->has_min_sizer = true;
    i->ideal_size = wl_size_from_96dpi(100, 100, dpi);
    i->min_size_calc = dialog_base_units_to_pixels(hwnd_edit, 20, 12);
    i->non_compact_height_min = i->min_size_calc;
    (void)font;
    return i;
}

WLItem *wl_imageview(HICON icon, int dpi) {
    (void)icon;
    WLItem *i = wl_item_new(WL_ITEM_IMAGEVIEW);
    /* ImageViewModeShrink: greedy flags, minSize = margin*2+1 = 1 */
    i->flags = LF_SHRINKABLE_HORZ | LF_SHRINKABLE_VERT | LF_GROWABLE_HORZ | LF_GROWABLE_VERT |
               LF_GREEDY_HORZ | LF_GREEDY_VERT;
    i->has_ideal_sizer = true;
    i->has_min_sizer = true;
    i->ideal_size = wl_size_from_96dpi(100, 100, dpi);
    i->min_size_calc = wlsize(1, 1);
    return i;
}

WLItem *wl_spacer(void) {
    WLItem *i = wl_item_new(WL_ITEM_SPACER);
    i->has_ideal_sizer = true;
    i->has_min_sizer = true;
    i->ideal_size = wlsize(0, 0); /* set by caller via dpi: 100x100 @96dpi */
    i->min_size_calc = wlsize(0, 0);
    return i;
}

WLItem *wl_box(int orientation, WLMargins margins96, int spacing96) {
    WLItem *i = wl_item_new(WL_ITEM_BOX);
    i->orientation = orientation;
    i->margins96 = margins96;
    i->spacing96 = spacing96;
    i->container_alignment = ALIGN_HV_DEFAULT;
    /* boxLayoutItem implements MinSizer and IdealSizer (IdealSize == MinSize) */
    i->has_min_sizer = true;
    i->has_ideal_sizer = true;
    return i;
}

WLItem *wl_groupbox(const WCHAR *title, HFONT font, int dpi, WLMargins inner_margins96, int inner_spacing96) {
    (void)title;
    WLItem *i = wl_item_new(WL_ITEM_GROUPBOX);
    /* compositePos = { IntFrom96DPI(1), headerHeight } */
    WLLayoutCtx tmp;
    wl_ctx_init(&tmp, dpi, NULL);
    int header = wl_measure_text(&tmp, NULL, L"gM", font, 0).height;
    wl_ctx_free(&tmp);
    i->composite_pos_x = wl_int_from_96dpi(1, dpi);
    i->composite_pos_y = header;
    WLItem *comp = wl_box(1, inner_margins96, inner_spacing96);
    comp->parent = i;
    i->children_box = comp;
    /* groupBoxLayoutItem implements MinSizer and IdealSizer */
    i->has_min_sizer = true;
    i->has_ideal_sizer = true;
    return i;
}

/* ---------- PerformLayout per item ---------- */
static void layout_subtree(WLItem *container, WLSize size, WLLayoutCtx *ctx);

static void perform_layout(WLItem *item, WLSize size, WLLayoutCtx *ctx) {
    item->size = size;
    if (item->kind == WL_ITEM_GROUPBOX) {
        /* groupBoxLayoutItem.PerformLayout: single composite child */
        WLItem *comp = item->children_box;
        WLRect b;
        b.x = item->composite_pos_x;
        b.y = item->composite_pos_y;
        b.width = size.width - item->composite_pos_x * 2;
        b.height = size.height - item->composite_pos_y - 4;
        comp->bounds = b;
        comp->size = wlsize(b.width, b.height);
        layout_subtree(comp, comp->size, ctx);
        return;
    }
    if (item->kind != WL_ITEM_BOX) return;
    item->client_size = size;
    WLRect cb = {0, 0, size.width, size.height};
    WLItem **filtered = xmalloc(sizeof(WLItem *) * (item->nchildren ? item->nchildren : 1));
    size_t nf = items_to_layout(item->children, item->nchildren, filtered, item->nchildren ? item->nchildren : 1, ctx);
    WLRect *results = xmalloc(sizeof(WLRect) * (nf ? nf : 1));
    box_layout_items(item, ctx, cb, filtered, nf, results);
    for (size_t i = 0; i < nf; i++) {
        filtered[i]->bounds = results[i];
        filtered[i]->size = wlsize(results[i].width, results[i].height);
        layout_subtree(filtered[i], filtered[i]->size, ctx);
    }
    free(filtered);
    free(results);
}

static void layout_subtree(WLItem *container, WLSize size, WLLayoutCtx *ctx) {
    perform_layout(container, size, ctx);
}

void wl_layout_tree(WLItem *root, WLSize size, WLLayoutCtx *ctx) {
    root->client_size = size;
    root->size = size;
    perform_layout(root, size, ctx);
}

void wl_apply(WLItem *item) {
    if (!item) return;
    if (item->hwnd && item->parent)   /* root is sized by the caller */
        SetWindowPos(item->hwnd, NULL, item->bounds.x, item->bounds.y,
                     item->bounds.width, item->bounds.height, SWP_NOZORDER | SWP_NOACTIVATE);
    if (item->kind == WL_ITEM_GROUPBOX) {
        if (item->extra_hwnd)
            SetWindowPos(item->extra_hwnd, NULL, 0, 0, item->bounds.width, item->bounds.height,
                         SWP_NOZORDER | SWP_NOACTIVATE);
        wl_apply(item->children_box);
        return;
    }
    for (size_t i = 0; i < item->nchildren; i++) wl_apply(item->children[i]);
}
