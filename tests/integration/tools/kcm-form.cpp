// SPDX-License-Identifier: MIT
// pnv-kcm-form STEPS: the installed subscriptions module, loaded as System Settings loads it, offscreen. STEPS is a
// JSON array of steps, each printing nothing but "state", which prints the module's state as a JSON line:
//   ["add", url]               the address typed and Add pressed
//   ["wait", seconds]          the event loop runs (the updater's Changed signals arrive)
//   ["check", [remark, ...]]   exactly these servers checked, then "Use the Checked Servers"
//   ["defaults", {...}]        mode by its data, kill-switch, dns; then "Apply to the Connections"
//   ["import", body]           a saved response pasted
//   ["remove", withConnections]
//   ["state"]
#include <KCModule>
#include <KPluginFactory>
#include <KPluginMetaData>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QElapsedTimer>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLineEdit>
#include <QPushButton>
#include <QTreeWidget>

#include <cstdio>

static void run(int ms)
{
    QElapsedTimer t;
    t.start();
    while (t.elapsed() < ms)
        QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
}

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    if (argc != 2) {
        fprintf(stderr, "usage: pnv-kcm-form STEPS\n");
        return 2;
    }
    const KPluginMetaData md = KPluginMetaData::findPluginById(QStringLiteral("plasma/kcms/systemsettings_qwidgets"),
                                                               QStringLiteral("kcm_pnv_subscriptions"));
    auto result = KPluginFactory::instantiatePlugin<KCModule>(md);
    if (!result) {
        fprintf(stderr, "cannot load the module: %s\n", qPrintable(result.errorText));
        return 1;
    }
    KCModule *kcm = result.plugin;
    QWidget *w = kcm->widget();
    w->show();
    kcm->load();
    const auto child = [w](auto *type, const char *name) {
        auto *c = w->findChild<std::remove_pointer_t<decltype(type)> *>(QLatin1String(name));
        if (!c) {
            fprintf(stderr, "no %s\n", name);
            exit(1);
        }
        return c;
    };
    for (const QJsonValue &v : QJsonDocument::fromJson(argv[1]).array()) {
        const QJsonArray step = v.toArray();
        const QString what = step[0].toString();
        if (what == QLatin1String("add")) {
            child((QLineEdit *)nullptr, "url")->setText(step[1].toString());
            child((QPushButton *)nullptr, "add")->click();
        } else if (what == QLatin1String("wait")) {
            run(int(step[1].toDouble() * 1000));
        } else if (what == QLatin1String("check")) {
            QStringList remarks;
            for (const QJsonValue &r : step[1].toArray())
                remarks << r.toString();
            QTreeWidget *servers = child((QTreeWidget *)nullptr, "servers");
            for (int i = 0; i < servers->topLevelItemCount(); i++) {
                QTreeWidgetItem *row = servers->topLevelItem(i);
                if (row->flags() & Qt::ItemIsUserCheckable)
                    row->setCheckState(0, remarks.contains(row->text(0)) ? Qt::Checked : Qt::Unchecked);
            }
            child((QPushButton *)nullptr, "applyServers")->click();
        } else if (what == QLatin1String("defaults")) {
            const QJsonObject d = step[1].toObject();
            QComboBox *routing = child((QComboBox *)nullptr, "routing");
            routing->setCurrentIndex(routing->findData(d.value(QStringLiteral("routing")).toString()));
            child((QCheckBox *)nullptr, "killSwitch")->setChecked(d.value(QStringLiteral("kill-switch")).toBool());
            child((QLineEdit *)nullptr, "dns")->setText(d.value(QStringLiteral("dns")).toString());
            child((QPushButton *)nullptr, "saveDefaults")->click();
        } else if (what == QLatin1String("import")) {
            QMetaObject::invokeMethod(kcm, "importResponse", Q_ARG(QString, step[1].toString()));
        } else if (what == QLatin1String("remove")) {
            QMetaObject::invokeMethod(kcm, "removeSubscription", Q_ARG(bool, step[1].toBool()));
        } else if (what == QLatin1String("state")) {
            QString state;
            QMetaObject::invokeMethod(kcm, "state", Q_RETURN_ARG(QString, state));
            printf("%s\n", qPrintable(state));
            fflush(stdout);
        } else {
            fprintf(stderr, "unknown step %s\n", qPrintable(what));
            return 2;
        }
    }
    delete kcm;
    return 0;
}
