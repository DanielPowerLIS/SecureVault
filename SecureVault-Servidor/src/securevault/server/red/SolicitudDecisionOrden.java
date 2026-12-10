/**
 *
 * @author daniel
 */
package securevault.server.red;

import java.util.Arrays;
import securevault.comun.dominio.DecisionOrden;
import securevault.comun.dominio.Folio;

 final class SolicitudDecisionOrden implements AutoCloseable {

    final Folio folio;
    final DecisionOrden decision;
    final byte[] firma;
    final String desafioId;
    final String codigoCifrado;

    SolicitudDecisionOrden(
            Folio folio,
            DecisionOrden decision,
            byte[] firma,
            String desafioId,
            String codigoCifrado) {
        this.folio = folio;
        this.decision = decision;
        this.firma = firma;
        this.desafioId = desafioId;
        this.codigoCifrado = codigoCifrado;
    }

    @Override
    public void close() {
        Arrays.fill(firma, (byte) 0);
    }
}
