// SPDX-License-Identifier: MIT
#include "authblock.h"

#include <KLocalizedString>
#include <QComboBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>

void pnvNameSecretField(QWidget *field, const QString &label)
{
    QString name = label;
    name.remove(QLatin1Char('&'));
    if (name.endsWith(QLatin1Char(':')))
        name.chop(1);
    if (auto *edit = field->findChild<QLineEdit *>())
        edit->setAccessibleName(name);
    // On Linux Qt names a combo box by its current item and takes its label from a buddy; this one has none.
    if (auto *storage = field->findChild<QComboBox *>())
        storage->setAccessibleDescription(i18nc("@info accessible description of a secret's storage choice", "%1 storage", name));
}

PnvAuthBlock::PnvAuthBlock(const QString &service, const QString &label, QWidget *secret, const QString &key,
                           std::function<QString()> text, QWidget *parent)
    : PnvBlock(service, parent)
    , m_key(key)
    , m_text(std::move(text))
{
    auto *form = new QFormLayout(this);
    auto *name = new QLabel(label, this);
    name->setObjectName(QStringLiteral("secretLabel"));
    name->setBuddy(secret);
    form->addRow(name, secret);
    pnvNameSecretField(secret, label);
    m_label = label.endsWith(QLatin1Char(':')) ? label.chopped(1) : label;
    auto *problems = new QLabel(this);
    problems->setObjectName(QStringLiteral("problems"));
    form->addRow(problems);
    setProblemLabel(problems);
}

void PnvAuthBlock::secretChanged()
{
    fieldChanged();
}

QList<PnvBlock::Field> PnvAuthBlock::fields() const
{
    if (m_key.isEmpty() || !m_text)
        return {};
    return {{m_key, m_label}};
}

void PnvAuthBlock::checkedValues(NMStringMap &data) const
{
    if (!m_key.isEmpty() && m_text)
        data.insert(m_key, m_text());
}
