#ifndef MYAPPNETC_WALKLAYOUT_H
#define MYAPPNETC_WALKLAYOUT_H

#include "util.h"

/* Faithful C port of Walk's BoxLayout (boxlayout.go) and of the layout item
 * size rules of Static/Label, PushButton, LineEdit, TextEdit, GroupBox,
 * ImageView and Composite, so the C window reproduces the Go window's exact
 * control geometry. All sizes are native pixels. */

/* Alignment2D (walk alignment.go) */
enum {
    ALIGN_HV_DEFAULT = 0,
    ALIGN_H_NEAR_V_NEAR, ALIGN_H_NEAR_V_CENTER, ALIGN_H_NEAR_V_FAR,
    ALIGN_H_CENTER_V_NEAR, ALIGN_H_CENTER_V_CENTER, ALIGN_H_CENTER_V_FAR,
    ALIGN_H_FAR_V_NEAR, ALIGN_H_FAR_V_CENTER, ALIGN_H_FAR_V_FAR
};

/* LayoutFlags (walk layoutflags.go) */
#define LF_SHRINKABLE_HORZ 0x01
#define LF_GROWABLE_HORZ   0x02
#define LF_GREEDY_HORZ     0x04
#define LF_SHRINKABLE_VERT 0x08
#define LF_GROWABLE_VERT   0x10
#define LF_GREEDY_VERT     0x20

typedef struct { int width, height; } WLSize;
typedef struct { int x, y, width, height; } WLRect;
typedef struct { int hnear, vnear, hfar, vfar; } WLMargins;

static inline WLSize wlsize(int w, int h) { WLSize s; s.width = w; s.height = h; return s; }
static inline int wl_maxi(int a, int b) { return a > b ? a : b; }
static inline int wl_mini(int a, int b) { return a < b ? a : b; }
static inline WLSize wl_max_size(WLSize a, WLSize b) {
    return wlsize(wl_maxi(a.width, b.width), wl_maxi(a.height, b.height));
}

typedef enum {
    WL_ITEM_STATIC,
    WL_ITEM_BUTTON,
    WL_ITEM_LINEEDIT,
    WL_ITEM_TEXTEDIT,
    WL_ITEM_IMAGEVIEW,
    WL_ITEM_SPACER,        /* spacerLayoutItem (greedy spacer) */
    WL_ITEM_BOX,           /* plain container with BoxLayout */
    WL_ITEM_GROUPBOX       /* groupBoxLayoutItem wrapping a composite */
} WLItemKind;

typedef struct WLItem WLItem;
typedef struct WLLayoutCtx WLLayoutCtx;

struct WLItem {
    WLItemKind kind;
    HWND hwnd;              /* real window for this item (may be NULL) */
    HWND extra_hwnd;        /* groupbox: inner BUTTON; static: inner static child */
    /* geometry from declarative MinSize/MaxSize (native px) */
    WLSize min_size;        /* geometry.MinSize */
    WLSize max_size;        /* geometry.MaxSize (0 = unbounded) */
    int alignment;          /* Alignment2D */
    bool visible;
    bool consume_when_invisible;
    /* layout flags */
    int flags;
    /* measured sizes (native px) */
    WLSize ideal_size;      /* IdealSizer result, or {0,0} */
    WLSize min_size_calc;   /* MinSizer result */
    bool has_min_sizer;
    bool has_ideal_sizer;
    bool has_hfw;           /* HeightForWidther present */
    int (*height_for_width)(WLItem *self, int width, WLLayoutCtx *ctx);
    /* TextEdit specifics */
    bool compact_height;
    WLSize non_compact_height_min;
    int textedit_margins_w, textedit_margins_h;
    /* GroupBox specifics */
    WLItem *children_box;   /* groupbox composite container item */
    int composite_pos_x, composite_pos_y;
    /* container specifics */
    int orientation;        /* 0 = horizontal, 1 = vertical */
    WLMargins margins96;
    int spacing96;
    int container_alignment;
    WLItem **children;
    size_t nchildren;
    /* results */
    WLSize size;
    WLSize client_size;
    WLRect bounds;
    struct WLItem *parent;
};

struct WLLayoutCtx {
    int dpi;
    HDC hdc;                 /* for text measuring */
    /* per-item min-size-effective cache, keyed by pointer */
    struct { WLItem *item; WLSize size; } *cache;
    size_t cache_len, cache_cap;
};

void wl_ctx_init(WLLayoutCtx *ctx, int dpi, HDC hdc);
void wl_ctx_free(WLLayoutCtx *ctx);
WLSize wl_min_size_effective(WLLayoutCtx *ctx, WLItem *item);

WLItem *wl_item_new(WLItemKind kind);
void wl_item_free(WLItem *item);
void wl_item_add(WLItem *parent, WLItem *child);

int wl_int_from_96dpi(int v, int dpi);

/* Layout the whole tree for a root client size; fills item->bounds recursively. */
void wl_layout_tree(WLItem *root, WLSize size, WLLayoutCtx *ctx);
/* Apply computed bounds to real windows. */
void wl_apply(WLItem *root);

/* Declarative helpers used by gui.c */
WLItem *wl_static(const WCHAR *text, HFONT font, int text_alignment_2d, int dpi);
WLItem *wl_static_colored(const WCHAR *text, HFONT font, int text_alignment_2d, int dpi, COLORREF color);
WLItem *wl_button(const WCHAR *text, HFONT font, int dpi);
WLItem *wl_lineedit(HWND hwnd_edit, HFONT font, int dpi);
WLItem *wl_textedit(HWND hwnd_edit, HFONT font, int dpi, const WCHAR *text);
WLItem *wl_imageview(HICON icon, int dpi);
WLItem *wl_spacer(void);
WLItem *wl_box(int orientation, WLMargins margins96, int spacing96);
WLItem *wl_groupbox(const WCHAR *title, HFONT font, int dpi, WLMargins inner_margins96, int inner_spacing96);
void wl_button_measure(WLItem *i, HWND button_hwnd);

/* Text measuring identical to Walk's calculateTextSize (DrawText path). */
WLSize wl_measure_text(WLLayoutCtx *ctx, HWND hwnd, const WCHAR *text, HFONT font, int width);

#endif
