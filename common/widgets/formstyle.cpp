// SPDX-License-Identifier: MIT
#include "formstyle.h"

#include <KLocalizedString>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QStyle>
#include <QTextDocument>
#include <QToolButton>
#include <QVBoxLayout>
#include <QWhatsThis>

#include "block.h"

void pnvFormStyle(QFormLayout *form)
{
    form->setLabelAlignment(Qt::AlignRight | Qt::AlignVCenter);
    // The column is centered already: a form of short fields alone would move its labels off the others' (0.6.1).
    form->setFormAlignment(Qt::AlignLeft | Qt::AlignTop);
    form->setFieldGrowthPolicy(QFormLayout::ExpandingFieldsGrow);
    form->setRowWrapPolicy(QFormLayout::DontWrapRows);
}

void pnvAlignForms(QWidget *root)
{
    QList<QLabel *> labels;
    int width = 0;
    for (QFormLayout *form : root->findChildren<QFormLayout *>()) {
        pnvFormStyle(form);
        // A block's form is one of a page's rows: the page sets the spacing between them.
        if (qobject_cast<PnvBlock *>(form->parentWidget()))
            form->setContentsMargins(0, 0, 0, 0);
        for (int row = 0; row < form->rowCount(); row++) {
            // A text across the whole row (a problem, an explanation) goes under the fields, in their column.
            if (QLayoutItem *span = form->itemAt(row, QFormLayout::SpanningRole); span && qobject_cast<QLabel *>(span->widget())) {
                QWidget *text = span->widget();
                const bool shown = form->isRowVisible(row);
                const QFormLayout::TakeRowResult taken = form->takeRow(row);
                delete taken.fieldItem;
                form->insertRow(row, static_cast<QWidget *>(nullptr), text);
                form->setRowVisible(row, shown);
            }
            QLayoutItem *item = form->itemAt(row, QFormLayout::LabelRole);
            if (auto *label = item ? qobject_cast<QLabel *>(item->widget()) : nullptr) {
                labels << label;
                width = qMax(width, label->sizeHint().width());
            }
            // A wrapped text in the field column takes the column's width, as a line edit does.
            QLayoutItem *field = form->itemAt(row, QFormLayout::FieldRole);
            if (auto *text = field ? qobject_cast<QLabel *>(field->widget()) : nullptr; text && text->wordWrap())
                text->setSizePolicy(QSizePolicy::Expanding, text->sizePolicy().verticalPolicy());
        }
    }
    for (QLabel *label : std::as_const(labels)) {
        label->setMinimumWidth(width);
        label->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    }
}

QBoxLayout *pnvColumn(QWidget *parent)
{
    auto *outer = new QHBoxLayout(parent);
    outer->setContentsMargins(0, 0, 0, 0);
    auto *column = new QWidget(parent);
    column->setMaximumWidth(column->fontMetrics().averageCharWidth() * 100);
    outer->addStretch(1);
    outer->addWidget(column, 1000);
    outer->addStretch(1);
    auto *layout = new QVBoxLayout(column);
    layout->setContentsMargins(0, 0, 0, 0);
    return layout;
}

QLabel *pnvHeading(const QString &title, QWidget *parent)
{
    auto *label = new QLabel(title, parent);
    QFont font = label->font();
    font.setBold(true);
    label->setFont(font);
    label->setAlignment(Qt::AlignHCenter);
    label->setContentsMargins(0, label->fontMetrics().height() / 2, 0, 0);
    label->setAccessibleName(title);
    return label;
}

QLabel *pnvPlainLabel(const QString &name, QWidget *parent)
{
    auto *label = new QLabel(parent);
    label->setObjectName(name);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    return label;
}

QToolButton *pnvHelpButton(const QString &name, const QString &text, QWidget *parent)
{
    auto *button = new QToolButton(parent);
    button->setObjectName(name);
    button->setIcon(QIcon::fromTheme(QStringLiteral("help-contextual")));
    button->setAutoRaise(true);
    button->setAccessibleName(i18nc("@info accessible name of a help button", "More about this"));
    pnvSetHelp(button, text);
    QObject::connect(button, &QToolButton::clicked, button, [button] {
        QWhatsThis::showText(button->mapToGlobal(QPoint(button->width() / 2, button->height())), button->toolTip(), button);
    });
    return button;
}

void pnvSetHelp(QToolButton *button, const QString &text)
{
    button->setToolTip(text.isEmpty() ? QString() : Qt::convertFromPlainText(text));
    button->setAccessibleDescription(text);
}

QWidget *pnvRow(const QList<QWidget *> &widgets, QWidget *parent)
{
    auto *row = new QWidget(parent);
    auto *layout = new QHBoxLayout(row);
    layout->setContentsMargins(0, 0, 0, 0);
    for (QWidget *w : widgets)
        layout->addWidget(w);
    layout->addStretch();
    // Tab goes through the row in its order, a help button right after its field.
    for (qsizetype i = 1; i < widgets.size(); i++)
        QWidget::setTabOrder(widgets[i - 1], widgets[i]);
    return row;
}

QWidget *pnvIndented(QWidget *field)
{
    auto *box = new QWidget(field->parentWidget());
    auto *layout = new QHBoxLayout(box);
    const QStyle *style = field->style();
    layout->setContentsMargins(style->pixelMetric(QStyle::PM_IndicatorWidth) + style->pixelMetric(QStyle::PM_CheckBoxLabelSpacing), 0, 0, 0);
    layout->addWidget(field);
    return box;
}

QToolButton *pnvHintToHelp(QFormLayout *form, QLabel *hint, QWidget *field)
{
    QToolButton *help = pnvHelpButton(hint->objectName(), hint->text(), field->parentWidget());
    form->removeRow(hint);
    int row = -1;
    QFormLayout::ItemRole role;
    form->getWidgetPosition(field, &row, &role);
    const QFormLayout::TakeRowResult taken = form->takeRow(row);
    QWidget *label = taken.labelItem ? taken.labelItem->widget() : nullptr;
    delete taken.labelItem;
    delete taken.fieldItem;
    QWidget *cell = pnvRow({field, help}, field->parentWidget());
    if (label)
        form->insertRow(row, label, cell);
    else
        form->insertRow(row, QString(), cell);
    return help;
}

PnvSection::PnvSection(const QString &title, QWidget *parent)
    : QWidget(parent)
    , m_header(new QToolButton(this))
    , m_body(new QWidget(this))
{
    m_header->setObjectName(QStringLiteral("sectionHeader"));
    m_header->setText(title);
    m_header->setAutoRaise(true);
    m_header->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    QFont font = m_header->font();
    font.setBold(true);
    m_header->setFont(font);
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->addWidget(m_header, 0, Qt::AlignHCenter);
    layout->addWidget(m_body);
    connect(m_header, &QToolButton::clicked, this, [this] {
        setExpanded(!isExpanded());
    });
    setExpanded(false);
}

bool PnvSection::isExpanded() const
{
    return m_body->isVisibleTo(this);
}

void PnvSection::setExpanded(bool expanded)
{
    m_header->setAccessibleDescription(expanded ? i18nc("@info accessible state of a section", "Expanded")
                                                : i18nc("@info accessible state of a section", "Collapsed"));
    m_header->setArrowType(expanded ? Qt::DownArrow : Qt::RightArrow);
    m_body->setVisible(expanded);
}
