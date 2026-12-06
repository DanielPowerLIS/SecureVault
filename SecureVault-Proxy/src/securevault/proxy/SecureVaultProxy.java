/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Main.java to edit this template
 */
package securevault.proxy;

import java.io.IOException;
import securevault.comun.cifrado.FirmadorHmac;
import securevault.proxy.red.DireccionServidor;
import securevault.proxy.red.ServidorProxy;

/**
 *
 * @author jdani
 */
public class SecureVaultProxy {

    public static final int PUERTO = 5000;
    public static final String HOST_SERVIDOR = "localhost";
    public static final int PUERTO_SERVIDOR = 5050;

    /**
     * @param args the command line arguments
     */
    public static void main(String[] args) throws IOException {
        // TODO: leer la dirección del servidor de la configuración
        DireccionServidor servidor = new DireccionServidor(HOST_SERVIDOR, PUERTO_SERVIDOR);
        new ServidorProxy(PUERTO, servidor, FirmadorHmac.desdeVariablesEntorno()).iniciar();
    }

}
