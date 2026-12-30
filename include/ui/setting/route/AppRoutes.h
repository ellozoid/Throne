#pragma once

#include "include/database/ProfilesRepo.h"
#include "include/global/Configs.hpp"
#include "include/ui/setting/ProcessPicker.h"
#include "include/ui/setting/route/RouteEditorCommon.h"
#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFileIconProvider>
#include <QHeaderView>
#include <QHostAddress>
#include <QPlainTextEdit>
#include <QFileInfo>
#include <QSignalBlocker>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <functional>
#include <optional>

namespace AppRoutes {
using Rule = Configs::RouteRule;
using Ref = std::shared_ptr<Rule>;
using Field = QStringList Rule::*;
inline constexpr Field fields[] = {&Rule::process_path, &Rule::process_name, &Rule::domain,
                                    &Rule::domain_suffix, &Rule::ip_cidr};
inline QString kind(Field f) {
    if (f == &Rule::process_path || f == &Rule::process_name) return "Приложение";
    if (f == &Rule::domain) return "Домен";
    if (f == &Rule::domain_suffix) return "С поддоменами";
    return "IP / сеть";
}

// Only expose single-condition local routes. Never simplify advanced rules on save.
inline Field simple(const Rule& r) {
    if (r.remote || r.type != Configs::custom || r.action != "route") return nullptr;
    for (auto f : fields) {
        if ((r.*f).size() != 1) continue;
        Rule expected;
        expected.name = r.name;
        expected.disabled = r.disabled;
        expected.outboundID = r.outboundID;
        expected.*f = r.*f;
        if (expected == r) return f;
    }
    return nullptr;
}

inline QString normalize(QString s, Field f) {
    s = s.trimmed();
    if (f == &Rule::ip_cidr) {
        const auto parts = s.split('/');
        QHostAddress ip;
        if (parts.size() > 2 || !ip.setAddress(parts.first()) || !ip.scopeId().isEmpty()) return {};
        const int bits = ip.protocol() == QAbstractSocket::IPv4Protocol ? 32 : 128;
        if (parts.size() == 1) return ip.toString() + "/" + QString::number(bits);
        if (!QRegularExpression("^[0-9]{1,3}$").match(parts.last()).hasMatch() || parts.last().toInt() > bits) return {};
        const auto subnet = QHostAddress::parseSubnet(s);
        if (subnet.second < 0 || subnet.first != ip) return {};
        return ip.toString() + "/" + QString::number(subnet.second);
    }
    if (s.endsWith('.')) s.chop(1);
    if (s.startsWith("*.") && f == &Rule::domain_suffix) s.remove(0, 2);
    if (s.isEmpty() || !QHostAddress(s).isNull()) return {};
    const auto host = QString::fromLatin1(QUrl::toAce(s.toLower()));
    static const QRegularExpression valid("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$");
    if (host.size() > 253) return {};
    for (const auto& part : host.split('.')) if (!valid.match(part).hasMatch()) return {};
    return host;
}

inline QString destination(int id) {
    if (id == Configs::directID) return "Напрямую";
    if (id == Configs::proxyID) return "Активный сервер";
    if (id == Configs::blockID) return "Блокировать";
    return id < 0 ? RouteEditor::ThenLabel(RouteEditor::ThenOfOutbound(id)) : RouteEditor::ProfileLabel(id);
}

inline QString country(QString label, QString measured) {
    if (!measured.isEmpty()) return measured.toUpper();
    const auto chars = label.toUcs4();
    for (qsizetype i = 1; i < chars.size(); ++i) {
        auto a = chars[i-1], b = chars[i];
        if (a >= 0x1f1e6 && a <= 0x1f1ff && b >= 0x1f1e6 && b <= 0x1f1ff)
            return QString(QChar(ushort('A' + a - 0x1f1e6))) + QChar(ushort('A' + b - 0x1f1e6));
    }
    return "—";
}

inline std::optional<int> choose(QWidget* parent, int current) {
    QDialog d(parent);
    d.setWindowTitle("Куда направлять трафик");
    d.resize(630, 460);
    auto layout = new QVBoxLayout(&d);
    auto bar = new QHBoxLayout;
    auto search = new QLineEdit;
    search->setPlaceholderText("Название сервера или группа");
    search->setClearButtonEnabled(true);
    auto region = new QComboBox;
    region->addItem("Все страны");
    auto online = new QCheckBox("Прошли тест");
    bar->addWidget(search, 1);
    bar->addWidget(region);
    bar->addWidget(online);
    layout->addLayout(bar);
    auto list = new QTreeWidget;
    list->setRootIsDecorated(false);
    list->setAlternatingRowColors(true);
    list->setHeaderLabels({"Сервер / действие", "Страна", "Последний тест"});
    list->header()->setStretchLastSection(false);
    list->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    list->setColumnWidth(2, 145);
    layout->addWidget(list);
    QStringList codes;
    auto add = [&](int id, const QString& text, const QString& code, int latency) {
        QString status;
        if (id >= 0) status = latency > 0 ? QString::number(latency) + " мс" : latency == 0 ? "Не проверен" : "Нет результата";
        auto row = new QTreeWidgetItem(list, {text, code, status});
        row->setData(0, Qt::UserRole, id);
        row->setData(1, Qt::UserRole, latency);
        row->setToolTip(0, text);
        if (id == current) list->setCurrentItem(row);
        if (!code.isEmpty() && !codes.contains(code)) codes.append(code);
    };
    for (int id : {Configs::proxyID, Configs::directID, Configs::blockID}) add(id, destination(id), {}, 0);
    for (const auto& [label, id] : RouteEditor::ProfileChoices()) {
        auto profile = Configs::dataManager->profilesRepo->GetProfile(id);
        if (profile) add(id, label, country(label, profile->test_country), profile->latency);
    }
    codes.sort();
    region->addItems(codes);
    layout->addWidget(new QLabel("Страна из теста IP или флага в названии. Задержка по последней проверке Throne."));
    auto buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    layout->addWidget(buttons);
    auto filter = [=] {
        for (int i = 0; i < list->topLevelItemCount(); ++i) {
            auto row = list->topLevelItem(i);
            row->setHidden(!row->text(0).contains(search->text().trimmed(), Qt::CaseInsensitive)
                || (region->currentIndex() && region->currentText() != row->text(1))
                || (online->isChecked() && row->data(1, Qt::UserRole).toInt() <= 0));
        }
        buttons->button(QDialogButtonBox::Ok)->setEnabled(list->currentItem() && !list->currentItem()->isHidden());
    };
    QObject::connect(search, &QLineEdit::textChanged, &d, filter);
    QObject::connect(region, &QComboBox::currentIndexChanged, &d, filter);
    QObject::connect(online, &QCheckBox::toggled, &d, filter);
    QObject::connect(list, &QTreeWidget::currentItemChanged, &d, filter);
    QObject::connect(list, &QTreeWidget::itemDoubleClicked, &d, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::accepted, &d, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &d, &QDialog::reject);
    filter();
    if (d.exec() != QDialog::Accepted || !list->currentItem() || list->currentItem()->isHidden()) return {};
    return list->currentItem()->data(0, Qt::UserRole).toInt();
}

class Page final : public QWidget {
    std::shared_ptr<Configs::RouteProfile> profile;
    std::function<void()> changed;
    QTreeWidget* list = new QTreeWidget;
    QLineEdit* search = new QLineEdit;
    QComboBox* scope = new QComboBox;
    QLabel* count = new QLabel;
    QFileIconProvider icons;

    Ref rule(QTreeWidgetItem* item) const {
        if (!item) return {};
        return profile->Rules.value(item->data(0, Qt::UserRole).toInt());
    }

    void filter() {
        int shown = 0;
        for (int i = 0; i < list->topLevelItemCount(); ++i) {
            auto row = list->topLevelItem(i);
            const auto haystack = row->toolTip(1) + " " + row->text(2) + " " + row->text(3);
            bool hide = !haystack.contains(search->text().trimmed(), Qt::CaseInsensitive)
                || (scope->currentIndex() == 1 && row->text(2) != "Приложение")
                || (scope->currentIndex() == 2 && row->text(2) == "Приложение")
                || (scope->currentIndex() == 3 && row->checkState(0) == Qt::Checked);
            row->setHidden(hide);
            if (!hide) ++shown;
        }
        count->setText(QString("%1 / %2").arg(shown).arg(list->topLevelItemCount()));
    }

    void add(Field field, const QStringList& targets) {
        QStringList pending;
        for (const auto& value : targets) {
            if (value.isEmpty() || pending.contains(value, Qt::CaseInsensitive)) continue;
            for (const auto& r : profile->Rules) {
                if (simple(*r) == field && ((*r).*field).contains(value, Qt::CaseInsensitive)) {
                    QMessageBox::information(this, "Уже добавлено", "Измените существующее назначение для " + value);
                    return;
                }
            }
            pending.append(value);
        }
        if (pending.isEmpty()) return;
        auto id = choose(this, -100);
        if (!id) return;
        // Keep DNS and sniffing prerequisites ahead of new routes. Never reorder existing rules.
        int pos = 0;
        for (const auto& r : profile->Rules) {
            if (r->action == "sniff" || r->action == "hijack-dns" || r->action == "resolve" ||
                r->action == "route-options" || r->action == "evaluate" || r->type == Configs::endpointPreferredBy) ++pos;
            else break;
        }
        QSet<QString> taken;
        for (const auto& r : profile->Rules) taken.insert(r->name);
        for (const auto& target : pending) {
            auto r = std::make_shared<Rule>();
            r->name = Configs::RouteProfile::NumberedRuleName(kind(field) + " · " + target, taken);
            taken.insert(r->name);
            (*r).*field = QStringList{target};
            r->outboundID = *id;
            profile->Rules.insert(pos++, r);
        }
        search->clear();
        scope->setCurrentIndex(0);
        reload();
        changed();
    }

public:
    void addPrograms() {
        ProcessPicker::Match mode = ProcessPicker::Match::Path;
        const auto values = ProcessPicker::Pick(this, {mode, ProcessPicker::Match::Name}, &mode);
        add(mode == ProcessPicker::Match::Name ? &Rule::process_name : &Rule::process_path, values);
    }

    void addAddress() {
        QDialog dialog(this);
        dialog.setWindowTitle("Добавить адреса");
        auto layout = new QVBoxLayout(&dialog);
        auto type = new QComboBox;
        type->addItems({"Домен и поддомены", "Только этот домен", "IP или сеть CIDR"});
        auto input = new QPlainTextEdit;
        auto tip = new QLabel;
        tip->setWordWrap(true);
        auto updateHint = [=] {
            input->setPlaceholderText(type->currentIndex() == 2 ? "192.0.2.10\n198.51.100.0/24\n2001:db8::/32" : "example.org\nvideo.example.net");
            tip->setText("По одному адресу на строку, без протокола и пути. Правило действует для всех приложений.");
        };
        connect(type, &QComboBox::currentIndexChanged, &dialog, updateHint);
        updateHint();
        layout->addWidget(type);
        layout->addWidget(input);
        layout->addWidget(tip);
        auto buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        buttons->button(QDialogButtonBox::Ok)->setText("Выбрать сервер…");
        layout->addWidget(buttons);
        QStringList targets;
        Field field = nullptr;
        connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
            field = type->currentIndex() == 2 ? &Rule::ip_cidr : type->currentIndex() == 1 ? &Rule::domain : &Rule::domain_suffix;
            targets.clear();
            for (const auto& s : input->toPlainText().split('\n')) {
                if (s.trimmed().isEmpty()) continue;
                auto value = normalize(s, field);
                if (value.isEmpty()) {
                    QMessageBox::warning(&dialog, "Проверьте адрес", "Некорректный адрес или граница сети: " + s.left(150));
                    return;
                }
                targets.append(value);
            }
            if (!targets.isEmpty()) dialog.accept();
        });
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        dialog.resize(470, 300);
        if (dialog.exec() == QDialog::Accepted) add(field, targets);
    }

    void edit() {
        auto r = rule(list->currentItem());
        if (!r || list->currentItem()->isHidden()) return;
        auto id = choose(this, r->outboundID);
        if (!id || *id == r->outboundID) return;
        r->outboundID = *id;
        reload();
        changed();
    }

public:
    Page(std::shared_ptr<Configs::RouteProfile> chain, std::function<void()> callback)
        : profile(std::move(chain)), changed(std::move(callback)) {
        auto layout = new QVBoxLayout(this);
        auto bar = new QHBoxLayout;
        auto app = new QPushButton("+ Приложение");
        auto address = new QPushButton("+ Адрес");
        search->setPlaceholderText("Поиск по пути, адресу или серверу");
        search->setClearButtonEnabled(true);
        scope->addItems({"Все", "Приложения", "Адреса", "Выключенные"});
        bar->addWidget(app);
        bar->addWidget(address);
        bar->addWidget(search, 1);
        bar->addWidget(scope);
        bar->addWidget(count);
        layout->addLayout(bar);
        list->setRootIsDecorated(false);
        list->setAlternatingRowColors(true);
        list->setHeaderLabels({"Вкл.", "Программа или адрес", "Тип", "Сервер"});
        list->setColumnWidth(0, 52);
        list->setColumnWidth(2, 145);
        list->header()->setStretchLastSection(false);
        for (int col : {1, 3}) list->header()->setSectionResizeMode(col, QHeaderView::Stretch);
        layout->addWidget(list, 1);
        auto bottom = new QHBoxLayout;
        auto change = new QPushButton("Сменить сервер…");
        auto raiseRule = new QPushButton("Выше");
        auto lowerRule = new QPushButton("Ниже");
        auto remove = new QPushButton("Удалить");
        bottom->addWidget(change);
        bottom->addWidget(raiseRule);
        bottom->addWidget(lowerRule);
        bottom->addStretch();
        bottom->addWidget(remove);
        layout->addLayout(bottom);
        auto help = new QLabel("Для программ включите TUN. Срабатывает первое подходящее правило. Выключенное правило пропускается. Полный порядок и сложные условия — на вкладке правил.");
        help->setWordWrap(true);
        layout->addWidget(help);
        for (auto button : {app, address, change, raiseRule, lowerRule, remove}) button->setAutoDefault(false);
        connect(app, &QPushButton::clicked, this, &Page::addPrograms);
        connect(address, &QPushButton::clicked, this, &Page::addAddress);
        connect(search, &QLineEdit::textChanged, this, &Page::filter);
        connect(scope, &QComboBox::currentIndexChanged, this, &Page::filter);
        connect(change, &QPushButton::clicked, this, &Page::edit);
        connect(list, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem*, int column) { if (column) edit(); });
        connect(list, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem* item, int column) {
            auto r = rule(item);
            if (column || !r) return;
            r->disabled = item->checkState(0) != Qt::Checked;
            filter();
            changed();
        });
        connect(remove, &QPushButton::clicked, this, [this] {
            auto r = rule(list->currentItem());
            if (!r || list->currentItem()->isHidden()) return;
            if (QMessageBox::question(this, "Удалить назначение?", r->name) != QMessageBox::Yes) return;
            profile->Rules.removeOne(r);
            reload();
            changed();
        });
        auto move = [this](int offset) {
            auto item = list->currentItem();
            if (!item || item->isHidden() || !search->text().isEmpty() || scope->currentIndex()) return;
            auto other = list->topLevelItem(list->indexOfTopLevelItem(item) + offset);
            if (!other) return;
            int a = item->data(0, Qt::UserRole).toInt(), b = other->data(0, Qt::UserRole).toInt();
            if (qAbs(a-b) > 1 && QMessageBox::question(this, "Изменить приоритет?", "Между строками есть другие правила. Переместить назначение через них?") != QMessageBox::Yes) return;
            profile->Rules.move(a,b);
            reload();
            list->setCurrentItem(list->topLevelItem(list->indexOfTopLevelItem(list->currentItem()) + offset));
            changed();
        };
        connect(raiseRule, &QPushButton::clicked, this, [move] { move(-1); });
        connect(lowerRule, &QPushButton::clicked, this, [move] { move(1); });
        auto canMove = [this, raiseRule, lowerRule] {
            const bool enabled = search->text().isEmpty() && !scope->currentIndex();
            raiseRule->setEnabled(enabled);
            lowerRule->setEnabled(enabled);
        };
        connect(scope, &QComboBox::currentIndexChanged, this, canMove);
        connect(search, &QLineEdit::textChanged, this, canMove);
    }

    void reload() {
        const QSignalBlocker block(list);
        const int selected = list->indexOfTopLevelItem(list->currentItem());
        list->clear();
        for (int i = 0; i < profile->Rules.size(); ++i) {
            const auto& r = *profile->Rules[i];
            auto f = simple(r);
            if (!f) continue;
            auto value = (r.*f).first();
            auto label = f == &Rule::process_path ? QFileInfo(value).fileName() : value;
            auto row = new QTreeWidgetItem(list, {QString(), label, kind(f), destination(r.outboundID)});
            row->setData(0, Qt::UserRole, i);
            row->setCheckState(0, r.disabled ? Qt::Unchecked : Qt::Checked);
            row->setToolTip(1, value);
            row->setToolTip(3, row->text(3));
            if (f == &Rule::process_path && !value.startsWith("//") && !value.startsWith("\\\\") && QFileInfo(value).isAbsolute())
                row->setIcon(1, icons.icon(QFileInfo(value)));
        }
        list->setCurrentItem(list->topLevelItem(qMax(0, selected)));
        filter();
    }
};
}
