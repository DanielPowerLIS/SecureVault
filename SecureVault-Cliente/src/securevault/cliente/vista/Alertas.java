package securevault.cliente.vista;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import javafx.application.Platform;
import javafx.event.EventHandler;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Label;
import javafx.scene.layout.Region;
import javafx.stage.Modality;
import javafx.stage.Window;
import javafx.stage.WindowEvent;

/**
 *
 * @author adair
 */
public final class Alertas {

    private static final Map<Window, Cola> COLAS = new HashMap<>();

    private Alertas() {
    }

    public static void informacion(Node referencia, String mensaje) {
        mostrar(referencia, Alert.AlertType.INFORMATION, mensaje);
    }

    public static void advertencia(Node referencia, String mensaje) {
        mostrar(referencia, Alert.AlertType.WARNING, mensaje);
    }

    public static void error(Node referencia, String mensaje) {
        mostrar(referencia, Alert.AlertType.ERROR, mensaje);
    }

    public static void mostrar(Node referencia, Alert.AlertType tipo, String mensaje) {
        Objects.requireNonNull(referencia, "La referencia visual es obligatoria.");
        Objects.requireNonNull(mensaje, "El mensaje es obligatorio.");
        if (tipo != Alert.AlertType.INFORMATION && tipo != Alert.AlertType.WARNING
                && tipo != Alert.AlertType.ERROR) {
            throw new IllegalArgumentException("Se requiere un aviso de información, advertencia o error.");
        }
        if (!Platform.isFxApplicationThread()) {
            Platform.runLater(() -> mostrar(referencia, tipo, mensaje));
            return;
        }
        Window propietario = ventanaDe(referencia);
        if (referencia instanceof Label) {
            ((Label) referencia).setText("");
        }
        if (mensaje.trim().isEmpty()) {
            return;
        }
        Platform.runLater(() -> {
            Window ventana = propietario != null ? propietario : ventanaDe(referencia);
            if (ventana == null || !ventana.isShowing()) {
                return;
            }
            Cola cola = COLAS.get(ventana);
            if (cola == null) {
                cola = new Cola(ventana);
                COLAS.put(ventana, cola);
            }
            cola.agregar(tipo, mensaje);
        });
    }

    private static Window ventanaDe(Node referencia) {
        return referencia.getScene() == null ? null : referencia.getScene().getWindow();
    }

    private static final class Cola {
        private final Window propietario;
        private final Deque<Alert> pendientes = new ArrayDeque<>();
        private final EventHandler<WindowEvent> alOcultar = evento -> cerrar();
        private Alert actual;
        private boolean cerrada;

        private Cola(Window propietario) {
            this.propietario = propietario;
            propietario.addEventHandler(WindowEvent.WINDOW_HIDDEN, alOcultar);
        }

        private void agregar(Alert.AlertType tipo, String mensaje) {
            if (cerrada || coincide(actual, tipo, mensaje)) {
                return;
            }
            for (Alert pendiente : pendientes) {
                if (coincide(pendiente, tipo, mensaje)) {
                    return;
                }
            }
            Alert alerta = new Alert(tipo);
            alerta.initOwner(propietario);
            alerta.initModality(Modality.WINDOW_MODAL);
            alerta.setTitle("SecureVault");
            alerta.setHeaderText(tipo == Alert.AlertType.ERROR ? "Error"
                    : tipo == Alert.AlertType.WARNING ? "Aviso" : "Información");
            alerta.setContentText(mensaje);
            alerta.setResizable(true);
            alerta.getDialogPane().setMinHeight(Region.USE_PREF_SIZE);
            alerta.getDialogPane().setPrefWidth(520);
            alerta.setOnHidden(evento -> {
                actual = null;
                if (cerrada || pendientes.isEmpty()) {
                    liberar();
                } else {
                    Platform.runLater(this::mostrarSiguiente);
                }
            });
            pendientes.addLast(alerta);
            mostrarSiguiente();
        }

        private void mostrarSiguiente() {
            if (cerrada || !propietario.isShowing()) {
                cerrar();
            } else if (actual == null && !pendientes.isEmpty()) {
                actual = pendientes.removeFirst();
                actual.show();
            }
        }

        private void cerrar() {
            cerrada = true;
            pendientes.clear();
            Alert abierta = actual;
            actual = null;
            if (abierta != null) {
                abierta.close();
            }
            liberar();
        }

        private void liberar() {
            propietario.removeEventHandler(WindowEvent.WINDOW_HIDDEN, alOcultar);
            if (COLAS.get(propietario) == this) {
                COLAS.remove(propietario);
            }
        }

        private static boolean coincide(Alert alerta, Alert.AlertType tipo, String mensaje) {
            return alerta != null && alerta.getAlertType() == tipo
                    && mensaje.equals(alerta.getContentText());
        }
    }
}
