package securevault.comun.dominio;

import java.math.BigDecimal;

/**
 *
 * @author adair
 */
public final class Monto {

    private final BigDecimal importe;

    public Monto(String montoIngresado) {
        if (montoIngresado == null || montoIngresado.trim().isEmpty()) {
            throw new IllegalArgumentException("El monto es obligatorio.");
        }

        String montoNormalizado = montoIngresado.trim();

        if (!montoNormalizado.matches("[0-9]{1,13}(\\.[0-9]{1,2})?")) {
            throw new IllegalArgumentException(
                "El monto debe tener hasta 13 dígitos enteros "
                + "y dos decimales. Usa punto decimal.");
        }

        BigDecimal importeValidado = new BigDecimal(montoNormalizado);

        if (importeValidado.signum() <= 0) {
            throw new IllegalArgumentException(
                    "El monto debe ser mayor que cero.");
        }

        this.importe = importeValidado.setScale(2);
    }

    public BigDecimal getImporte() {
        return importe;
    }

    @Override
    public String toString() {
        return importe.toPlainString();
    }
}
