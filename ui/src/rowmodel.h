// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <QAbstractListModel>
#include <QJsonArray>
#include <QtQml/qqmlregistration.h>

// A list from the core. Rows carry a "key"; set() turns the new list into the smallest changes, so
// that what is on the screen stays the same object while its numbers change: a button that is being
// pressed is not replaced under the finger.
class RowModel : public QAbstractListModel {
    Q_OBJECT
    QML_ANONYMOUS
    Q_PROPERTY(int count READ count NOTIFY countChanged)

public:
    RowModel(QList<QByteArray> roles, QObject *parent);
    int rowCount(const QModelIndex &parent = {}) const override { return parent.isValid() ? 0 : count(); }
    int count() const { return int(m_rows.size()); }
    QVariant data(const QModelIndex &index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;
    void set(const QJsonArray &rows);

Q_SIGNALS:
    void countChanged();

private:
    using Row = QList<QVariant>; // in the order of m_roles, the first is the key
    QList<QByteArray> m_roles;
    QList<Row> m_rows;
};
