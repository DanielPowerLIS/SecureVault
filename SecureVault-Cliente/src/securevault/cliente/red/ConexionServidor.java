package securevault.cliente.red;

import java.io.IOException;
import securevault.comun.protocolo.Mensaje;

public interface ConexionServidor {

    Mensaje enviar(Mensaje peticion) throws IOException;
}
