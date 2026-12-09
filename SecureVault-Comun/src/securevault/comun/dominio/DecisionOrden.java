package securevault.comun.dominio;

import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 *
 * @author adair
 */
public final class DecisionOrden {

    private final EstadoOrden estadoFinal;
    private final String motivoDecision;

    public DecisionOrden(EstadoOrden estadoFinal, String motivoDecision) {
        this.estadoFinal = Objects.requireNonNull(estadoFinal,
                "La decisión de la orden es obligatoria.");
        if (estadoFinal != EstadoOrden.AUTORIZADA && estadoFinal != EstadoOrden.RECHAZADA) {
            throw new IllegalArgumentException("La decisión debe autorizar o rechazar la orden.");
        }
        String motivoNormalizado = motivoDecision == null ? "" : motivoDecision.trim();
        if (estadoFinal == EstadoOrden.RECHAZADA && motivoNormalizado.isEmpty()) {
            throw new IllegalArgumentException("El motivo del rechazo es obligatorio.");
        }
        if (motivoNormalizado.codePointCount(0, motivoNormalizado.length()) > 500) {
            throw new IllegalArgumentException("El motivo no puede superar 500 caracteres.");
        }
        if (!StandardCharsets.UTF_8.newEncoder().canEncode(motivoNormalizado)) {
            throw new IllegalArgumentException("El motivo contiene caracteres Unicode inválidos.");
        }
        this.motivoDecision = motivoNormalizado;
    }

    public EstadoOrden getEstadoFinal() {
        return estadoFinal;
    }

    public String getMotivoDecision() {
        return motivoDecision;
    }
}
