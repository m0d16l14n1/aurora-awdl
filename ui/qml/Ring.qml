// SPDX-License-Identifier: GPL-2.0-only
import QtQuick
import QtQuick.Shapes

// Progress around a device: sending on the outer ring, receiving on the inner one. -1 is none.
Item {
    id: ring
    property real outPart: -1
    property real inPart: -1
    readonly property real thick: 3.5

    component Arc: Shape {
        id: arc
        property real part
        property color color
        property real inset
        readonly property real r: width / 2 - inset - ring.thick / 2

        anchors.fill: parent
        visible: part >= 0
        preferredRendererType: Shape.CurveRenderer
        ShapePath {
            strokeWidth: ring.thick
            strokeColor: Theme.tint(arc.color, 0.22)
            fillColor: "transparent"
            PathAngleArc { centerX: arc.width / 2; centerY: arc.height / 2; radiusX: arc.r; radiusY: arc.r; startAngle: 0; sweepAngle: 360 }
        }
        ShapePath {
            strokeWidth: ring.thick
            strokeColor: arc.color
            fillColor: "transparent"
            capStyle: ShapePath.RoundCap
            PathAngleArc {
                centerX: arc.width / 2; centerY: arc.height / 2; radiusX: arc.r; radiusY: arc.r; startAngle: -90
                sweepAngle: 360 * Math.max(0.015, arc.part)
                Behavior on sweepAngle { NumberAnimation { duration: 300 } }
            }
        }
    }

    Loader {
        anchors.fill: parent
        active: ring.outPart >= 0
        sourceComponent: Arc { part: ring.outPart; color: Theme.everyone; inset: 0 }
    }
    Loader {
        anchors.fill: parent
        active: ring.inPart >= 0
        sourceComponent: Arc { part: ring.inPart; color: Theme.good; inset: ring.outPart >= 0 ? ring.thick + 2 : 0 }
    }
}
