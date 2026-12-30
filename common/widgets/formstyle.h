// SPDX-License-Identifier: MIT
// The forms' layout (12.16; design.md, "The forms' layout"): Plasma's forms in widgets. Headings instead of group
// frames, one column of labels right-aligned to the middle, a column of reasonable width, buttons at their own width,
// long explanations behind a help button.
#pragma once

#include <QWidget>

#include "pnv_widgets_export.h"

class QBoxLayout;
class QFormLayout;
class QLabel;
class QToolButton;

// Labels right-aligned, the form at the left of its column (which pnvColumn centers).
PNV_WIDGETS_EXPORT void pnvFormStyle(QFormLayout *form);
// pnvFormStyle on every form under root, and one label column over them all: each label as wide as the widest.
PNV_WIDGETS_EXPORT void pnvAlignForms(QWidget *root);
// A column of a form's reasonable width, centered in parent's layout; its own layout is returned.
PNV_WIDGETS_EXPORT QBoxLayout *pnvColumn(QWidget *parent);
// A section's heading, in place of a group's frame.
PNV_WIDGETS_EXPORT QLabel *pnvHeading(const QString &title, QWidget *parent = nullptr);
// A wrapped text the user can select, never rich: provider text goes through it (9.20).
PNV_WIDGETS_EXPORT QLabel *pnvPlainLabel(const QString &name, QWidget *parent = nullptr);
// A help button: its text in a tooltip, shown on a click, and its accessible description.
PNV_WIDGETS_EXPORT QToolButton *pnvHelpButton(const QString &name, const QString &text, QWidget *parent = nullptr);
// A help button's text, always plain: a tooltip and QWhatsThis would take markup in it, provider text included.
PNV_WIDGETS_EXPORT void pnvSetHelp(QToolButton *button, const QString &text);
// widgets in a row at their own width, then a stretch: one cell of a form.
PNV_WIDGETS_EXPORT QWidget *pnvRow(const QList<QWidget *> &widgets, QWidget *parent = nullptr);
// field moved right by a check box's indicator: a setting that depends on the check box above it.
PNV_WIDGETS_EXPORT QWidget *pnvIndented(QWidget *field);
// hint's row of form replaced by a help button beside field, named as hint was, with its text.
PNV_WIDGETS_EXPORT QToolButton *pnvHintToHelp(QFormLayout *form, QLabel *hint, QWidget *field);

// A section that opens and closes under its heading.
class PNV_WIDGETS_EXPORT PnvSection : public QWidget
{
    Q_OBJECT
public:
    explicit PnvSection(const QString &title, QWidget *parent = nullptr);
    QWidget *body() const
    {
        return m_body;
    }
    bool isExpanded() const;
    void setExpanded(bool expanded);

private:
    QToolButton *m_header;
    QWidget *m_body;
};
