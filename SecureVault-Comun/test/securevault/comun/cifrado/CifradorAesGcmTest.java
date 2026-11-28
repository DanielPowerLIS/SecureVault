package securevault.comun.cifrado;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.junit.Test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;

/**
 * Pruebas de {@link CifradorAesGcm}.
 */
public class CifradorAesGcmTest {

    private static final byte[] BENEFICIARIO = "Proveedora del Golfo S.A.".getBytes(StandardCharsets.UTF_8);
    private static final int POSICION_ALTERADA = 20;
    private static final int BIT_ALTERADO = 1;
    private static final int TAMANO_LLAVE_CORTA = 16;
    private static final int TAMANO_DATOS_INCOMPLETOS = 10;

    private final CifradorAesGcm cifrador = new CifradorAesGcm();

    @Test
    public void descifrar_DatosCifrados_DevuelveDatosOriginales() throws ExcepcionCifrado {
        byte[] llave = cifrador.generarLlave();
        byte[] beneficiarioDescifrado = cifrador.descifrar(llave, cifrador.cifrar(llave, BENEFICIARIO));
        assertArrayEquals(BENEFICIARIO, beneficiarioDescifrado);
    }

    @Test
    public void cifrar_MismosDatosDosVeces_ProduceResultadosDistintos() throws ExcepcionCifrado {
        byte[] llave = cifrador.generarLlave();
        byte[] primerCifrado = cifrador.cifrar(llave, BENEFICIARIO);
        byte[] segundoCifrado = cifrador.cifrar(llave, BENEFICIARIO);
        assertFalse(Arrays.equals(primerCifrado, segundoCifrado));
    }

    @Test(expected = ExcepcionCifrado.class)
    public void descifrar_UnBitAlterado_LanzaExcepcion() throws ExcepcionCifrado {
        byte[] llave = cifrador.generarLlave();
        byte[] datosAlterados = cifrador.cifrar(llave, BENEFICIARIO);
        datosAlterados[POSICION_ALTERADA] ^= BIT_ALTERADO;
        cifrador.descifrar(llave, datosAlterados);
    }

    @Test(expected = ExcepcionCifrado.class)
    public void descifrar_LlaveDistinta_LanzaExcepcion() throws ExcepcionCifrado {
        byte[] datosCifrados = cifrador.cifrar(cifrador.generarLlave(), BENEFICIARIO);
        cifrador.descifrar(cifrador.generarLlave(), datosCifrados);
    }

    @Test(expected = ExcepcionCifrado.class)
    public void descifrar_DatosIncompletos_LanzaExcepcion() throws ExcepcionCifrado {
        cifrador.descifrar(cifrador.generarLlave(), new byte[TAMANO_DATOS_INCOMPLETOS]);
    }

    @Test(expected = IllegalArgumentException.class)
    public void cifrar_LlaveCorta_LanzaExcepcion() throws ExcepcionCifrado {
        cifrador.cifrar(new byte[TAMANO_LLAVE_CORTA], BENEFICIARIO);
    }
}
