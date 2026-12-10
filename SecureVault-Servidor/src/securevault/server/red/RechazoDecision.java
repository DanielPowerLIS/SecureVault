/**
 *
 * @author daniel
 */
package securevault.server.red;

import java.security.GeneralSecurityException;
import securevault.comun.protocolo.CodigoError;

 final class RechazoDecision extends GeneralSecurityException {

    private static final long serialVersionUID = 1L;

    final CodigoError codigo;

    RechazoDecision(CodigoError codigo) {
        super(codigo.name());
        this.codigo = codigo;
    }
}
